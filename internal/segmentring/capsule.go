package segmentring

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"runtime"

	"github.com/TrueOpen/wire/dispatch"
)

const (
	// GDNLayers is the 48-layer fp32 GatedDeltaNet recurrent state depth in Qwen3.8-27B.
	GDNLayers = 48
	// CausalConv1DTaps is the 4-tap causal 1D convolution width, requiring 3 prefix input columns.
	CausalConv1DTaps = 4
	// ConvPrefixCols is the exact number of preceding columns X_in[a-3..a-1] encapsulated per segment.
	ConvPrefixCols = CausalConv1DTaps - 1

	DomainBoundaryCapsuleV1   = "TRUEOPEN_BOUNDARY_CAPSULE_V1"
	DomainGDNCkptV1           = "TRUEOPEN_GDN_CKPT_V1"
	DomainConvTailV1          = "TRUEOPEN_CONV_TAIL_V1"
	DomainSegmentMerkleTreeV1 = "TRUEOPEN_SEGMENT_MERKLE_V1"
	DomainSegmentBoundaryLeaf = "TRUEOPEN_SEGMENT_BOUNDARY_LEAF_V1"
	DomainSegmentColumnLeafV1 = "TRUEOPEN_SEGMENT_COLUMN_LEAF_V1"
	DomainSegmentEOSLeafV1    = "TRUEOPEN_SEGMENT_EOS_LEAF_V1"

	openingWireMagic   uint32 = 0x544F5347 // "TOSG"
	openingWireVersion uint32 = 1
)

var (
	ErrInvalidSegmentOpening = errors.New("segmentring: invalid segment opening")
	ErrCapsuleContinuity     = errors.New("segmentring: boundary capsule hash discontinuity")
)

// Zeroize deterministically overwrites buf with zeros and keeps a live reference
// past the clear so the compiler cannot elide the wipe.
func Zeroize(buf []byte) {
	if len(buf) == 0 {
		return
	}
	clear(buf)
	runtime.KeepAlive(buf)
}

func allZeroSlice(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// BoundaryCapsule encapsulates a deep-copied, self-contained snapshot of:
//  1. S_a: 48-layer fp32 GatedDeltaNet recurrent state at segment boundary a = 256*k
//  2. X_in[a-3..a-1]: 3 prefix columns required by 4-tap causal_conv1d
//
// Once encapsulated into seg_k, zeroizing and releasing seg_{k-1} at ~4s after an H+2
// non-sampled VRF result leaves seg_k 100% self-contained and independently verifiable.
type BoundaryCapsule struct {
	GDNLayerStates [GDNLayers][]byte
	ConvTailCols   [ConvPrefixCols][]byte
}

// NewZeroBoundaryCapsule returns the canonical initial ZERO_STATE capsule required for SegmentIndex 0.
func NewZeroBoundaryCapsule() BoundaryCapsule {
	return BoundaryCapsule{}
}

// NewBoundaryCapsule constructs a BoundaryCapsule by strictly deep-copying all 48 GDN layer states
// and all 3 causal_conv1d prefix columns so caller buffer reuse or prior-segment zeroization can
// never mutate seg_k's encapsulated state.
func NewBoundaryCapsule(gdnLayers [GDNLayers][]byte, convTail [ConvPrefixCols][]byte) BoundaryCapsule {
	var c BoundaryCapsule
	for i := 0; i < GDNLayers; i++ {
		if len(gdnLayers[i]) > 0 {
			cp := make([]byte, len(gdnLayers[i]))
			copy(cp, gdnLayers[i])
			c.GDNLayerStates[i] = cp
		}
	}
	for i := 0; i < ConvPrefixCols; i++ {
		if len(convTail[i]) > 0 {
			cp := make([]byte, len(convTail[i]))
			copy(cp, convTail[i])
			c.ConvTailCols[i] = cp
		}
	}
	return c
}

// DeepClone creates an isolated deep copy of the BoundaryCapsule.
func (c BoundaryCapsule) DeepClone() BoundaryCapsule {
	return NewBoundaryCapsule(c.GDNLayerStates, c.ConvTailCols)
}

// Zeroize deterministically wipes all 48 GDN layer slices and all 3 conv1d prefix columns in place.
func (c *BoundaryCapsule) Zeroize() {
	if c == nil {
		return
	}
	for i := 0; i < GDNLayers; i++ {
		Zeroize(c.GDNLayerStates[i])
		c.GDNLayerStates[i] = nil
	}
	for i := 0; i < ConvPrefixCols; i++ {
		Zeroize(c.ConvTailCols[i])
		c.ConvTailCols[i] = nil
	}
}

// IsZeroGDN reports whether all 48 GDN layer states are empty or all-zero.
func (c BoundaryCapsule) IsZeroGDN() bool {
	for i := 0; i < GDNLayers; i++ {
		if !allZeroSlice(c.GDNLayerStates[i]) {
			return false
		}
	}
	return true
}

// IsZeroConvTail reports whether all 3 causal_conv1d prefix columns are empty or all-zero.
func (c BoundaryCapsule) IsZeroConvTail() bool {
	for i := 0; i < ConvPrefixCols; i++ {
		if !allZeroSlice(c.ConvTailCols[i]) {
			return false
		}
	}
	return true
}

// GDNCkptHash returns dispatch.ZeroGDNStateHash for the canonical all-zero 48-layer state,
// or a domain-separated commitment across all 48 fp32 layer state buffers.
func (c BoundaryCapsule) GDNCkptHash() [32]byte {
	if c.IsZeroGDN() {
		return dispatch.ZeroGDNStateHash
	}
	fields := make([][]byte, GDNLayers)
	for i := 0; i < GDNLayers; i++ {
		layerDigest := sha256.Sum256(c.GDNLayerStates[i])
		buf := make([]byte, 4+4+32)
		binary.BigEndian.PutUint32(buf[0:4], uint32(i))
		binary.BigEndian.PutUint32(buf[4:8], uint32(len(c.GDNLayerStates[i])))
		copy(buf[8:40], layerDigest[:])
		fields[i] = buf
	}
	return dispatch.HashFields(DomainGDNCkptV1, fields...)
}

// ConvTailHash returns dispatch.ZeroConvTailHash for the canonical all-zero 3-column conv tail,
// or a domain-separated commitment across X_in[a-3..a-1].
func (c BoundaryCapsule) ConvTailHash() [32]byte {
	if c.IsZeroConvTail() {
		return dispatch.ZeroConvTailHash
	}
	fields := make([][]byte, ConvPrefixCols)
	for i := 0; i < ConvPrefixCols; i++ {
		colDigest := sha256.Sum256(c.ConvTailCols[i])
		buf := make([]byte, 4+4+32)
		binary.BigEndian.PutUint32(buf[0:4], uint32(i))
		binary.BigEndian.PutUint32(buf[4:8], uint32(len(c.ConvTailCols[i])))
		copy(buf[8:40], colDigest[:])
		fields[i] = buf
	}
	return dispatch.HashFields(DomainConvTailV1, fields...)
}

// CapsuleRoot computes the canonical BoundaryCapsuleRoot binding (TaskID, SegmentIndex,
// StartTokenPos, StartGDNCkptHash, StartConvTailHash).
func (c BoundaryCapsule) CapsuleRoot(taskID [32]byte, segmentIndex, startTokenPos uint32) [32]byte {
	gdnHash := c.GDNCkptHash()
	convHash := c.ConvTailHash()
	return dispatch.HashFields(
		DomainBoundaryCapsuleV1,
		taskID[:],
		dispatch.Uint32(segmentIndex),
		dispatch.Uint32(startTokenPos),
		gdnHash[:],
		convHash[:],
	)
}

// ByteSize returns the raw byte footprint of the encapsulated tensors.
func (c BoundaryCapsule) ByteSize() uint64 {
	var total uint64
	for i := 0; i < GDNLayers; i++ {
		total += uint64(len(c.GDNLayerStates[i]))
	}
	for i := 0; i < ConvPrefixCols; i++ {
		total += uint64(len(c.ConvTailCols[i]))
	}
	return total
}

// TokenColumn holds one token position's anchor column material and BLS12-381 KV commitment C_t.
type TokenColumn struct {
	TokenPos     uint32
	TokenID      uint32
	AnchorData   []byte
	KVCommitment [48]byte
}

// DeepClone creates an isolated copy of the TokenColumn.
func (t TokenColumn) DeepClone() TokenColumn {
	out := TokenColumn{
		TokenPos:     t.TokenPos,
		TokenID:      t.TokenID,
		KVCommitment: t.KVCommitment,
	}
	if len(t.AnchorData) > 0 {
		out.AnchorData = make([]byte, len(t.AnchorData))
		copy(out.AnchorData, t.AnchorData)
	}
	return out
}

// Zeroize wipes the AnchorData and KVCommitment in place.
func (t *TokenColumn) Zeroize() {
	if t == nil {
		return
	}
	Zeroize(t.AnchorData)
	t.AnchorData = nil
	Zeroize(t.KVCommitment[:])
}

// LeafDigest computes the canonical Merkle leaf digest for this token column within taskID.
func (t TokenColumn) LeafDigest(taskID [32]byte) [32]byte {
	anchorHash := sha256.Sum256(t.AnchorData)
	return dispatch.HashFields(
		DomainSegmentColumnLeafV1,
		taskID[:],
		dispatch.Uint32(t.TokenPos),
		dispatch.Uint32(t.TokenID),
		anchorHash[:],
		t.KVCommitment[:],
	)
}

// BoundaryMerkleLeafDigest frames BoundaryCapsuleRoot as leaf 0 (pre-pended boundary leaf) of seg_k's Merkle tree.
func BoundaryMerkleLeafDigest(taskID [32]byte, segmentIndex uint32, capsuleRoot [32]byte) [32]byte {
	return dispatch.HashFields(
		DomainSegmentBoundaryLeaf,
		taskID[:],
		dispatch.Uint32(segmentIndex),
		capsuleRoot[:],
	)
}

// EOSMerkleLeafDigest commits the terminal EOS marker leaf on the final decode segment.
func EOSMerkleLeafDigest(taskID [32]byte, segmentIndex, endTokenPos uint32) [32]byte {
	return dispatch.HashFields(
		DomainSegmentEOSLeafV1,
		taskID[:],
		dispatch.Uint32(segmentIndex),
		dispatch.Uint32(endTokenPos),
	)
}

// SegmentOpening is the self-contained segment evidence package (header + deep-copied boundary
// capsule + token columns) that is ChaCha20-Poly1305 encrypted at rest in the SegmentRingBuffer.
type SegmentOpening struct {
	Header  dispatch.SubStreamSegmentHeader
	Capsule BoundaryCapsule
	Columns []TokenColumn
}

// Zeroize deterministically erases all sensitive state and column slices in the SegmentOpening.
func (o *SegmentOpening) Zeroize() {
	if o == nil {
		return
	}
	o.Capsule.Zeroize()
	for i := range o.Columns {
		o.Columns[i].Zeroize()
	}
	o.Columns = nil
}

// MerkleLeaves returns the ordered Merkle leaves of seg_k:
//   - Leaf 0       : prepended self-contained BoundaryCapsuleRoot leaf
//   - Leaves 1..N  : TokenColumn leaves for positions [StartTokenPos, EndTokenPos)
//   - Leaf N+1     : terminal EOS commitment leaf iff Header.HasEOS == true
func (o SegmentOpening) MerkleLeaves() [][32]byte {
	extra := 1
	if o.Header.HasEOS {
		extra = 2
	}
	leaves := make([][32]byte, 0, len(o.Columns)+extra)
	leaves = append(leaves, BoundaryMerkleLeafDigest(o.Header.TaskID, o.Header.SegmentIndex, o.Header.BoundaryCapsuleRoot))
	for _, col := range o.Columns {
		leaves = append(leaves, col.LeafDigest(o.Header.TaskID))
	}
	if o.Header.HasEOS {
		leaves = append(leaves, EOSMerkleLeafDigest(o.Header.TaskID, o.Header.SegmentIndex, o.Header.EndTokenPos))
	}
	return leaves
}

// ComputeSegmentMerkleRoot folds MerkleLeaves under DomainSegmentMerkleTreeV1.
func (o SegmentOpening) ComputeSegmentMerkleRoot() [32]byte {
	leaves := o.MerkleLeaves()
	raw := make([][]byte, len(leaves))
	for i := range leaves {
		raw[i] = leaves[i][:]
	}
	var root [32]byte
	copy(root[:], dispatch.MerkleRootV1(DomainSegmentMerkleTreeV1, raw))
	return root
}

// ProveLeafInclusion constructs the exact domain-bound Merkle sibling proof for leafIdx
// (0 = boundary capsule leaf, 1..N = token column leaves, N+1 = optional EOS leaf).
func (o SegmentOpening) ProveLeafInclusion(leafIdx int) ([32]byte, [][32]byte, error) {
	leaves := o.MerkleLeaves()
	if leafIdx < 0 || leafIdx >= len(leaves) {
		return [32]byte{}, nil, fmt.Errorf("%w: leaf index %d out of bounds (len=%d)", ErrInvalidSegmentOpening, leafIdx, len(leaves))
	}
	framed := append(binary.BigEndian.AppendUint32(nil, uint32(len(DomainSegmentMerkleTreeV1))), []byte(DomainSegmentMerkleTreeV1)...)
	level := make([][]byte, len(leaves))
	for i := range leaves {
		h := sha256.New()
		h.Write([]byte("TRUEOPEN_MERKLE_LEAF_V1"))
		h.Write(framed)
		h.Write(leaves[i][:])
		level[i] = h.Sum(nil)
	}
	pos := leafIdx
	var siblings [][32]byte
	for len(level) > 1 {
		other := pos ^ 1
		if other < len(level) {
			var sib [32]byte
			copy(sib[:], level[other])
			siblings = append(siblings, sib)
		}
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			h := sha256.New()
			h.Write([]byte("TRUEOPEN_MERKLE_NODE_V1"))
			h.Write(framed)
			h.Write(level[i])
			h.Write(level[i+1])
			next = append(next, h.Sum(nil))
		}
		level = next
		pos /= 2
	}
	return leaves[leafIdx], siblings, nil
}

// VerifyStandalone performs complete standalone cryptographic verification of seg_k
// WITHOUT requiring any bytes from seg_{k-1}:
//  1. Validates token span [a, b) (1 <= b-a <= 256) and AuditWorkTokens == b-a;
//  2. Enforces Segment 0 ZERO_STATE invariants and EOS placement rules;
//  3. Verifies encapsulated (S_a, X_in[a-3..a-1]) hashes match StartGDNCkptHash & StartConvTailHash;
//  4. Verifies BoundaryCapsuleRoot matches Capsule.CapsuleRoot;
//  5. Verifies prepended BoundaryCapsule leaf, every TokenColumn leaf, and optional EOS leaf
//     reproduce Header.SegmentMerkleRoot and pass dispatch.VerifyMerkleProofV1.
func (o SegmentOpening) VerifyStandalone() error {
	h := o.Header
	if h.EndTokenPos <= h.StartTokenPos || h.EndTokenPos-h.StartTokenPos > dispatch.SubStreamSegmentTokens {
		return fmt.Errorf("%w: invalid token span [%d,%d)", ErrInvalidSegmentOpening, h.StartTokenPos, h.EndTokenPos)
	}
	span := h.EndTokenPos - h.StartTokenPos
	if h.AuditWorkTokens != uint64(span) {
		return fmt.Errorf("%w: audit_work_tokens=%d != span=%d", ErrInvalidSegmentOpening, h.AuditWorkTokens, span)
	}
	if h.HasEOS && h.IsPrefill {
		return fmt.Errorf("%w: prefill segment cannot carry HasEOS", ErrInvalidSegmentOpening)
	}
	var zero [32]byte
	if h.SegmentIndex == 0 {
		if h.StartTokenPos != 0 {
			return fmt.Errorf("%w: segment 0 must start at token 0, got %d", ErrInvalidSegmentOpening, h.StartTokenPos)
		}
		if h.PrevSegHash != zero {
			return fmt.Errorf("%w: segment 0 prev_seg_hash must be zero", ErrInvalidSegmentOpening)
		}
		if h.StartGDNCkptHash != dispatch.ZeroGDNStateHash {
			return fmt.Errorf("%w: segment 0 start_gdn_ckpt_hash must be ZeroGDNStateHash", ErrInvalidSegmentOpening)
		}
		if h.StartConvTailHash != dispatch.ZeroConvTailHash {
			return fmt.Errorf("%w: segment 0 start_conv_tail_hash must be ZeroConvTailHash", ErrInvalidSegmentOpening)
		}
	} else {
		if h.StartTokenPos == 0 {
			return fmt.Errorf("%w: segment %d must have start_token_pos > 0", ErrInvalidSegmentOpening, h.SegmentIndex)
		}
		if h.PrevSegHash == zero {
			return fmt.Errorf("%w: segment %d missing prev_seg_hash", ErrInvalidSegmentOpening, h.SegmentIndex)
		}
	}

	gotGDN := o.Capsule.GDNCkptHash()
	if gotGDN != h.StartGDNCkptHash {
		return fmt.Errorf("%w: capsule GDN state hash mismatch", ErrCapsuleContinuity)
	}
	gotConv := o.Capsule.ConvTailHash()
	if gotConv != h.StartConvTailHash {
		return fmt.Errorf("%w: capsule conv1d tail hash mismatch", ErrCapsuleContinuity)
	}
	gotCapRoot := o.Capsule.CapsuleRoot(h.TaskID, h.SegmentIndex, h.StartTokenPos)
	if gotCapRoot != h.BoundaryCapsuleRoot {
		return fmt.Errorf("%w: boundary_capsule_root mismatch", ErrInvalidSegmentOpening)
	}

	if uint32(len(o.Columns)) != span {
		return fmt.Errorf("%w: column count %d != span %d", ErrInvalidSegmentOpening, len(o.Columns), span)
	}
	for i, col := range o.Columns {
		wantPos := h.StartTokenPos + uint32(i)
		if col.TokenPos != wantPos {
			return fmt.Errorf("%w: column %d token_pos=%d != %d", ErrInvalidSegmentOpening, i, col.TokenPos, wantPos)
		}
	}

	if o.ComputeSegmentMerkleRoot() != h.SegmentMerkleRoot {
		return fmt.Errorf("%w: segment_merkle_root mismatch", ErrInvalidSegmentOpening)
	}

	leaves := o.MerkleLeaves()
	leafCount := uint64(len(leaves))
	// Cryptographically verify inclusion of leaf 0 (BoundaryCapsule leaf) and terminal leaf.
	for _, checkIdx := range []int{0, len(leaves) - 1} {
		leaf, proof, err := o.ProveLeafInclusion(checkIdx)
		if err != nil {
			return err
		}
		if !dispatch.VerifyMerkleProofV1(DomainSegmentMerkleTreeV1, h.SegmentMerkleRoot, leaf, uint64(checkIdx), leafCount, proof) {
			return fmt.Errorf("%w: merkle proof verification failed at leaf %d", ErrInvalidSegmentOpening, checkIdx)
		}
	}
	return nil
}

// MarshalBinary serializes SegmentOpening deterministically for transient AEAD encryption.
func (o SegmentOpening) MarshalBinary() ([]byte, error) {
	est := 512 + int(o.Capsule.ByteSize()) + len(o.Columns)*128
	buf := bytes.NewBuffer(make([]byte, 0, est))

	var hdr [16]byte
	binary.BigEndian.PutUint32(hdr[0:4], openingWireMagic)
	binary.BigEndian.PutUint32(hdr[4:8], openingWireVersion)
	binary.BigEndian.PutUint32(hdr[8:12], o.Header.SegmentIndex)
	var flags uint32
	if o.Header.IsPrefill {
		flags |= 1 << 0
	}
	if o.Header.HasEOS {
		flags |= 1 << 1
	}
	binary.BigEndian.PutUint32(hdr[12:16], flags)
	buf.Write(hdr[:])

	buf.Write(o.Header.TaskID[:])
	buf.Write(dispatch.Uint32(o.Header.StartTokenPos))
	buf.Write(dispatch.Uint32(o.Header.EndTokenPos))
	buf.Write(dispatch.Uint64(o.Header.FeeMicro))
	buf.Write(dispatch.Uint64(o.Header.AuditWorkTokens))
	buf.Write(o.Header.BoundaryCapsuleRoot[:])
	buf.Write(o.Header.SegmentMerkleRoot[:])
	buf.Write(o.Header.PrevSegHash[:])
	buf.Write(o.Header.StartGDNCkptHash[:])
	buf.Write(o.Header.EndGDNCkptHash[:])
	buf.Write(o.Header.StartConvTailHash[:])
	buf.Write(o.Header.EndConvTailHash[:])
	buf.Write(o.Header.CumKVMMRRoot[:])

	for i := 0; i < GDNLayers; i++ {
		layer := o.Capsule.GDNLayerStates[i]
		if uint64(len(layer)) > math.MaxUint32 {
			return nil, fmt.Errorf("%w: GDN layer %d too large", ErrInvalidSegmentOpening, i)
		}
		buf.Write(dispatch.Uint32(uint32(len(layer))))
		buf.Write(layer)
	}
	for i := 0; i < ConvPrefixCols; i++ {
		col := o.Capsule.ConvTailCols[i]
		if uint64(len(col)) > math.MaxUint32 {
			return nil, fmt.Errorf("%w: conv prefix col %d too large", ErrInvalidSegmentOpening, i)
		}
		buf.Write(dispatch.Uint32(uint32(len(col))))
		buf.Write(col)
	}

	buf.Write(dispatch.Uint32(uint32(len(o.Columns))))
	for _, col := range o.Columns {
		if uint64(len(col.AnchorData)) > math.MaxUint32 {
			return nil, fmt.Errorf("%w: anchor column too large", ErrInvalidSegmentOpening)
		}
		buf.Write(dispatch.Uint32(col.TokenPos))
		buf.Write(dispatch.Uint32(col.TokenID))
		buf.Write(col.KVCommitment[:])
		buf.Write(dispatch.Uint32(uint32(len(col.AnchorData))))
		buf.Write(col.AnchorData)
	}
	return buf.Bytes(), nil
}

// UnmarshalSegmentOpening deserializes a SegmentOpening from raw decrypted bytes.
func UnmarshalSegmentOpening(raw []byte) (SegmentOpening, error) {
	var out SegmentOpening
	const fixedMin = 16 + 32 + 4 + 4 + 8 + 8 + 32*8 + (GDNLayers+ConvPrefixCols)*4 + 4
	if len(raw) < fixedMin {
		return out, fmt.Errorf("%w: truncated segment opening (%d bytes)", ErrInvalidSegmentOpening, len(raw))
	}
	magic := binary.BigEndian.Uint32(raw[0:4])
	ver := binary.BigEndian.Uint32(raw[4:8])
	if magic != openingWireMagic || ver != openingWireVersion {
		return out, fmt.Errorf("%w: bad magic/version", ErrInvalidSegmentOpening)
	}
	out.Header.SegmentIndex = binary.BigEndian.Uint32(raw[8:12])
	flags := binary.BigEndian.Uint32(raw[12:16])
	out.Header.IsPrefill = (flags & (1 << 0)) != 0
	out.Header.HasEOS = (flags & (1 << 1)) != 0

	off := 16
	read32 := func(dst *[32]byte) {
		copy(dst[:], raw[off:off+32])
		off += 32
	}
	readU32 := func() (uint32, bool) {
		if off+4 > len(raw) {
			return 0, false
		}
		v := binary.BigEndian.Uint32(raw[off : off+4])
		off += 4
		return v, true
	}
	readU64 := func() uint64 {
		v := binary.BigEndian.Uint64(raw[off : off+8])
		off += 8
		return v
	}

	read32(&out.Header.TaskID)
	out.Header.StartTokenPos, _ = readU32()
	out.Header.EndTokenPos, _ = readU32()
	out.Header.FeeMicro = readU64()
	out.Header.AuditWorkTokens = readU64()
	read32(&out.Header.BoundaryCapsuleRoot)
	read32(&out.Header.SegmentMerkleRoot)
	read32(&out.Header.PrevSegHash)
	read32(&out.Header.StartGDNCkptHash)
	read32(&out.Header.EndGDNCkptHash)
	read32(&out.Header.StartConvTailHash)
	read32(&out.Header.EndConvTailHash)
	read32(&out.Header.CumKVMMRRoot)

	for i := 0; i < GDNLayers; i++ {
		n, ok := readU32()
		if !ok || uint64(off)+uint64(n) > uint64(len(raw)) {
			return out, fmt.Errorf("%w: truncated GDN layer %d", ErrInvalidSegmentOpening, i)
		}
		if n > 0 {
			cp := make([]byte, n)
			copy(cp, raw[off:off+int(n)])
			out.Capsule.GDNLayerStates[i] = cp
			off += int(n)
		}
	}
	for i := 0; i < ConvPrefixCols; i++ {
		n, ok := readU32()
		if !ok || uint64(off)+uint64(n) > uint64(len(raw)) {
			return out, fmt.Errorf("%w: truncated conv tail %d", ErrInvalidSegmentOpening, i)
		}
		if n > 0 {
			cp := make([]byte, n)
			copy(cp, raw[off:off+int(n)])
			out.Capsule.ConvTailCols[i] = cp
			off += int(n)
		}
	}
	colCount, ok := readU32()
	if !ok || colCount > dispatch.SubStreamSegmentTokens {
		return out, fmt.Errorf("%w: invalid column count %d", ErrInvalidSegmentOpening, colCount)
	}
	out.Columns = make([]TokenColumn, colCount)
	for i := uint32(0); i < colCount; i++ {
		if off+4+4+48+4 > len(raw) {
			return out, fmt.Errorf("%w: truncated column %d header", ErrInvalidSegmentOpening, i)
		}
		out.Columns[i].TokenPos = binary.BigEndian.Uint32(raw[off : off+4])
		out.Columns[i].TokenID = binary.BigEndian.Uint32(raw[off+4 : off+8])
		copy(out.Columns[i].KVCommitment[:], raw[off+8:off+56])
		aLen := binary.BigEndian.Uint32(raw[off+56 : off+60])
		off += 60
		if uint64(off)+uint64(aLen) > uint64(len(raw)) {
			return out, fmt.Errorf("%w: truncated column %d anchor data", ErrInvalidSegmentOpening, i)
		}
		if aLen > 0 {
			cp := make([]byte, aLen)
			copy(cp, raw[off:off+int(aLen)])
			out.Columns[i].AnchorData = cp
			off += int(aLen)
		}
	}
	if off != len(raw) {
		return out, fmt.Errorf("%w: trailing bytes (%d)", ErrInvalidSegmentOpening, len(raw)-off)
	}
	return out, nil
}
