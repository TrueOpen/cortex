package segmentring

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

const (
	// DefaultSegmentWindow is the 2s maximum microbatch flush window for active segments.
	DefaultSegmentWindow = 2 * time.Second
)

var (
	ErrStreamAlreadyFinalized = errors.New("segmentring: stream already finalized with EOS")
	ErrPrefillAfterDecode     = errors.New("segmentring: uncached prefill cannot follow decode tokens")
	ErrEmptyDecodeEOS         = errors.New("segmentring: terminal EOS requires at least one decode token")
)

// SegmentSink receives sealed self-contained SegmentOpenings as they are cut.
type SegmentSink interface {
	CommitSegment(opening SegmentOpening, currentHeight uint64) ([32]byte, error)
}

// StepInput carries one token step's evidence, fee, cumulative KV MMR root, and
// resulting recurrent/convolution state at the end of that token step.
type StepInput struct {
	TokenID      uint32
	AnchorData   []byte
	KVCommitment [48]byte
	FeeMicro     uint64
	CumKVMMRRoot [32]byte
	// NextCapsule holds the 48-layer fp32 GDN state S_{t+1} and 3-column causal_conv1d
	// prefix tail X_in[t-2..t] AFTER processing this token position t.
	NextCapsule BoundaryCapsule
}

// StreamSegmenter slices both uncached Prompt Prefill and streaming Decode tokens
// into unified <= 256-token (or 2s window / [DONE]) self-contained SubStreamSegments,
// enforcing cross-segment cryptographic state lock-chains and deep-copied BoundaryCapsules.
type StreamSegmenter struct {
	mu            sync.Mutex
	taskID        [32]byte
	window        time.Duration
	sink          SegmentSink
	finalized     bool
	seenDecode    bool
	nextTokenPos  uint32
	nextSegIdx    uint32
	prevSegDigest [32]byte

	// currentBoundary is deep-copied at the start of the next segment seg_k = [a, b).
	currentBoundary BoundaryCapsule

	// Active segment accumulator.
	bufActive     bool
	bufIsPrefill  bool
	bufStartPos   uint32
	bufStartedAt  time.Time
	bufCapsule    BoundaryCapsule
	bufColumns    []TokenColumn
	bufFeeMicro   uint64
	bufLastKVRoot [32]byte
	bufEndCapsule BoundaryCapsule

	emittedHeaders []dispatch.SubStreamSegmentHeader
}

// NewStreamSegmenter initializes a unified 256-token / 2s segmenter for taskID starting
// from the canonical ZERO_STATE boundary capsule required at SegmentIndex 0.
func NewStreamSegmenter(taskID [32]byte, window time.Duration, sink SegmentSink) *StreamSegmenter {
	if window <= 0 {
		window = DefaultSegmentWindow
	}
	return &StreamSegmenter{
		taskID:          taskID,
		window:          window,
		sink:            sink,
		currentBoundary: NewZeroBoundaryCapsule(),
	}
}

// EmittedHeaders returns a copy of all SubStreamSegmentHeaders emitted so far.
func (s *StreamSegmenter) EmittedHeaders() []dispatch.SubStreamSegmentHeader {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]dispatch.SubStreamSegmentHeader, len(s.emittedHeaders))
	copy(out, s.emittedHeaders)
	return out
}

// PushPrefillStep appends one uncached Prompt Prefill token step, automatically cutting
// a 256-token self-contained SubStreamSegment whenever the segment reaches 256 tokens.
func (s *StreamSegmenter) PushPrefillStep(step StepInput, now time.Time, currentHeight uint64) (*SegmentOpening, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finalized {
		return nil, ErrStreamAlreadyFinalized
	}
	if s.seenDecode || (s.bufActive && !s.bufIsPrefill) {
		return nil, ErrPrefillAfterDecode
	}
	return s.pushStepLocked(true, step, now, currentHeight)
}

// PushDecodeStep appends one streaming Decode token step, automatically flushing any
// pending partial Prefill segment before transitioning to Decode and cutting a 256-token
// SubStreamSegment whenever the decode buffer reaches 256 tokens.
func (s *StreamSegmenter) PushDecodeStep(step StepInput, now time.Time, currentHeight uint64) ([]SegmentOpening, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finalized {
		return nil, ErrStreamAlreadyFinalized
	}
	var out []SegmentOpening
	if s.bufActive && s.bufIsPrefill {
		flushed, err := s.flushLocked(false, currentHeight)
		if err != nil {
			return nil, err
		}
		out = append(out, flushed)
	}
	s.seenDecode = true
	seg, err := s.pushStepLocked(false, step, now, currentHeight)
	if err != nil {
		return out, err
	}
	if seg != nil {
		out = append(out, *seg)
	}
	return out, nil
}

func (s *StreamSegmenter) pushStepLocked(isPrefill bool, step StepInput, now time.Time, currentHeight uint64) (*SegmentOpening, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if !s.bufActive {
		// Enforce Segment 0 canonical ZERO_STATE invariant.
		if s.nextSegIdx == 0 {
			if !s.currentBoundary.IsZeroGDN() || !s.currentBoundary.IsZeroConvTail() {
				return nil, fmt.Errorf("%w: segment 0 initial boundary must be ZERO_STATE", ErrCapsuleContinuity)
			}
		}
		s.bufActive = true
		s.bufIsPrefill = isPrefill
		s.bufStartPos = s.nextTokenPos
		s.bufStartedAt = now
		// Deep-copy S_a and X_in[a-3..a-1] directly into this segment's own capsule!
		s.bufCapsule = s.currentBoundary.DeepClone()
		s.bufColumns = make([]TokenColumn, 0, int(dispatch.SubStreamSegmentTokens))
		s.bufFeeMicro = 0
	}

	col := TokenColumn{
		TokenPos:     s.nextTokenPos,
		TokenID:      step.TokenID,
		KVCommitment: step.KVCommitment,
	}
	if len(step.AnchorData) > 0 {
		col.AnchorData = make([]byte, len(step.AnchorData))
		copy(col.AnchorData, step.AnchorData)
	}
	s.bufColumns = append(s.bufColumns, col)
	feeSum, err := dispatch.CheckedAddUint64(s.bufFeeMicro, step.FeeMicro)
	if err != nil {
		return nil, err
	}
	s.bufFeeMicro = feeSum
	s.bufLastKVRoot = step.CumKVMMRRoot
	s.bufEndCapsule = step.NextCapsule.DeepClone()
	s.nextTokenPos++

	if uint32(len(s.bufColumns)) >= dispatch.SubStreamSegmentTokens {
		seg, err := s.flushLocked(false, currentHeight)
		if err != nil {
			return nil, err
		}
		return &seg, nil
	}
	return nil, nil
}

// FlushWindow flushes the currently buffered segment if at least s.window (default 2s)
// has elapsed since its first token arrived.
func (s *StreamSegmenter) FlushWindow(now time.Time, currentHeight uint64) (*SegmentOpening, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finalized || !s.bufActive || len(s.bufColumns) == 0 {
		return nil, nil
	}
	if now.Sub(s.bufStartedAt) < s.window {
		return nil, nil
	}
	seg, err := s.flushLocked(false, currentHeight)
	if err != nil {
		return nil, err
	}
	return &seg, nil
}

// FinalizeEOS handles stream [DONE] termination:
//   - If there is an active partial prefill segment and finalStep == nil, returns ErrEmptyDecodeEOS
//     because ADR-0047 / ValidateSegmentChain permits HasEOS strictly on a terminal decode segment.
//   - If finalStep != nil, appends that terminal decode token (e.g. EOS token) and seals HasEOS = true.
//   - If finalStep == nil and an unsealed decode segment is buffered, seals that decode segment with HasEOS = true.
func (s *StreamSegmenter) FinalizeEOS(finalStep *StepInput, now time.Time, currentHeight uint64) ([]SegmentOpening, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finalized {
		return nil, ErrStreamAlreadyFinalized
	}
	var out []SegmentOpening
	if s.bufActive && s.bufIsPrefill {
		if finalStep == nil {
			return nil, ErrEmptyDecodeEOS
		}
		flushed, err := s.flushLocked(false, currentHeight)
		if err != nil {
			return nil, err
		}
		out = append(out, flushed)
	}

	if finalStep != nil {
		s.seenDecode = true
		if now.IsZero() {
			now = time.Now()
		}
		// If buffer already holds 255 tokens, adding finalStep hits 256 AND must carry HasEOS = true!
		// So if buffer somehow had 256 (impossible because pushStep auto-flushes at 256), flush first.
		if !s.bufActive {
			if s.nextSegIdx == 0 && (!s.currentBoundary.IsZeroGDN() || !s.currentBoundary.IsZeroConvTail()) {
				return out, fmt.Errorf("%w: segment 0 initial boundary must be ZERO_STATE", ErrCapsuleContinuity)
			}
			s.bufActive = true
			s.bufIsPrefill = false
			s.bufStartPos = s.nextTokenPos
			s.bufStartedAt = now
			s.bufCapsule = s.currentBoundary.DeepClone()
			s.bufColumns = make([]TokenColumn, 0, int(dispatch.SubStreamSegmentTokens))
			s.bufFeeMicro = 0
		}
		col := TokenColumn{
			TokenPos:     s.nextTokenPos,
			TokenID:      finalStep.TokenID,
			KVCommitment: finalStep.KVCommitment,
		}
		if len(finalStep.AnchorData) > 0 {
			col.AnchorData = make([]byte, len(finalStep.AnchorData))
			copy(col.AnchorData, finalStep.AnchorData)
		}
		s.bufColumns = append(s.bufColumns, col)
		feeSum, err := dispatch.CheckedAddUint64(s.bufFeeMicro, finalStep.FeeMicro)
		if err != nil {
			return out, err
		}
		s.bufFeeMicro = feeSum
		s.bufLastKVRoot = finalStep.CumKVMMRRoot
		s.bufEndCapsule = finalStep.NextCapsule.DeepClone()
		s.nextTokenPos++
	}

	if !s.bufActive || s.bufIsPrefill || len(s.bufColumns) == 0 {
		return out, ErrEmptyDecodeEOS
	}

	termSeg, err := s.flushLocked(true, currentHeight)
	if err != nil {
		return out, err
	}
	out = append(out, termSeg)
	if err := dispatch.ValidateSegmentChain(s.emittedHeaders, true); err != nil {
		return out, fmt.Errorf("terminal segment chain invariant violation: %w", err)
	}
	s.finalized = true
	s.currentBoundary.Zeroize()
	return out, nil
}

func (s *StreamSegmenter) flushLocked(hasEOS bool, currentHeight uint64) (SegmentOpening, error) {
	span := uint32(len(s.bufColumns))
	endPos := s.bufStartPos + span
	startGDN := s.bufCapsule.GDNCkptHash(s.bufStartPos)
	startConv := s.bufCapsule.ConvTailHash(s.bufStartPos)
	endGDN := s.bufEndCapsule.GDNCkptHash(endPos)
	endConv := s.bufEndCapsule.ConvTailHash(endPos)
	capRoot := s.bufCapsule.BoundaryCapsuleRoot(s.bufStartPos)

	opening := SegmentOpening{
		Header: dispatch.SubStreamSegmentHeader{
			TaskID:              s.taskID,
			SegmentIndex:        s.nextSegIdx,
			IsPrefill:           s.bufIsPrefill,
			StartTokenPos:       s.bufStartPos,
			EndTokenPos:         endPos,
			FeeMicro:            s.bufFeeMicro,
			AuditWorkTokens:     uint64(span),
			BoundaryCapsuleRoot: capRoot,
			PrevSegHash:         s.prevSegDigest,
			StartGDNCkptHash:    startGDN,
			EndGDNCkptHash:      endGDN,
			StartConvTailHash:   startConv,
			EndConvTailHash:     endConv,
			CumKVMMRRoot:        s.bufLastKVRoot,
			HasEOS:              hasEOS,
		},
		Capsule: s.bufCapsule.DeepClone(),
		Columns: make([]TokenColumn, len(s.bufColumns)),
	}
	for i := range s.bufColumns {
		opening.Columns[i] = s.bufColumns[i].DeepClone()
	}
	opening.Header.SegmentMerkleRoot = opening.ComputeSegmentMerkleRoot()

	candidateChain := append(append([]dispatch.SubStreamSegmentHeader(nil), s.emittedHeaders...), opening.Header)
	if err := dispatch.ValidateSegmentChain(candidateChain, hasEOS); err != nil {
		return SegmentOpening{}, fmt.Errorf("segment %d failed chain validation: %w", s.nextSegIdx, err)
	}

	if s.sink != nil {
		if _, err := s.sink.CommitSegment(opening, currentHeight); err != nil {
			return SegmentOpening{}, err
		}
	}

	s.emittedHeaders = append(s.emittedHeaders, opening.Header)
	s.prevSegDigest = opening.Header.Digest()
	s.nextSegIdx++

	// Advance boundary capsule for seg_{k+1} and zeroize old buffer working state.
	s.currentBoundary.Zeroize()
	s.currentBoundary = s.bufEndCapsule.DeepClone()
	s.bufCapsule.Zeroize()
	s.bufEndCapsule.Zeroize()
	for i := range s.bufColumns {
		s.bufColumns[i].Zeroize()
	}
	s.bufColumns = nil
	s.bufActive = false
	s.bufFeeMicro = 0

	return opening, nil
}
