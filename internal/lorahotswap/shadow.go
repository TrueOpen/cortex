package lorahotswap

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
)

// TensorDtype identifies the floating-point format of a GPU base model weight tensor.
type TensorDtype uint8

const (
	DtypeBF16 TensorDtype = iota + 1
	DtypeFP32

	// MaxHotSwapBudget is the <15ms target SLO for dynamic user LoRA unmounting,
	// 0-ulp base weight restoration, and next-user LoRA mounting.
	MaxHotSwapBudget = 15 * time.Millisecond

	DomainCleanBaseModelMerkleV1 = "TRUEOPEN_CLEAN_BASE_WEIGHTS_V1"
)

// ShadowState represents the state machine of CleanBaseWeightShadow.
type ShadowState string

const (
	StateCleanReady  ShadowState = "CLEAN_READY"
	StateLoRAMounted ShadowState = "LORA_MOUNTED"
	StateQuarantined ShadowState = "QUARANTINED"
)

var (
	ErrShadowQuarantined      = errors.New("lorahotswap: base weights quarantined due to post-unmount digest mismatch; refusing inference to prevent IVC_STEP_SAMPLE_V1 false slash")
	ErrLoRAAlreadyMounted     = errors.New("lorahotswap: another LoRA is currently mounted; call SwitchLoRA or UnmountLoRA first")
	ErrUnknownBaseLayer       = errors.New("lorahotswap: LoRA delta targets unregistered base model layer")
	ErrLayerByteSizeMismatch  = errors.New("lorahotswap: LoRA delta byte length does not match base layer tensor")
	ErrLayerAlignmentInvalid  = errors.New("lorahotswap: tensor byte length not aligned to dtype element width")
)

// BaseLayerTensor binds a mutable active weight buffer (representing GPU VRAM / mapped tensor memory)
// alongside its floating-point element dtype.
type BaseLayerTensor struct {
	Dtype TensorDtype
	// ActiveWeights is the live weight buffer read by the diffusion engine during IVC_STEP_SAMPLE_V1.
	ActiveWeights []byte
}

// LoRALayerDelta holds the pre-multiplied adapter update (B @ A) for one target layer.
type LoRALayerDelta struct {
	LayerName  string
	Scale      float32
	DeltaBytes []byte
}

// Zeroize wipes private user LoRA delta weights from memory.
func (d *LoRALayerDelta) Zeroize() {
	if d == nil {
		return
	}
	segmentring.Zeroize(d.DeltaBytes)
	d.DeltaBytes = nil
}

// BF16ToFloat32 converts an IEEE-754 brain-float16 uint16 bit pattern to float32.
func BF16ToFloat32(b uint16) float32 {
	return math.Float32frombits(uint32(b) << 16)
}

// Float32ToBF16RoundNearestEven converts float32 to IEEE-754 bf16 using round-to-nearest-even.
func Float32ToBF16RoundNearestEven(f float32) uint16 {
	bits := math.Float32bits(f)
	// NaN propagation
	if (bits&0x7f800000) == 0x7f800000 && (bits&0x007fffff) != 0 {
		return uint16((bits >> 16) | 0x0040)
	}
	roundingBias := uint32(0x00007fff) + ((bits >> 16) & 1)
	return uint16((bits + roundingBias) >> 16)
}

func dtypeElemWidth(dt TensorDtype) (int, error) {
	switch dt {
	case DtypeBF16:
		return 2, nil
	case DtypeFP32:
		return 4, nil
	default:
		return 0, fmt.Errorf("lorahotswap: unsupported dtype %d", dt)
	}
}

func applyInPlaceDelta(dt TensorDtype, active []byte, delta []byte, scale float32) {
	switch dt {
	case DtypeBF16:
		for off := 0; off < len(active); off += 2 {
			w := BF16ToFloat32(binary.LittleEndian.Uint16(active[off : off+2]))
			d := BF16ToFloat32(binary.LittleEndian.Uint16(delta[off : off+2]))
			merged := Float32ToBF16RoundNearestEven(w + scale*d)
			binary.LittleEndian.PutUint16(active[off:off+2], merged)
		}
	case DtypeFP32:
		for off := 0; off < len(active); off += 4 {
			w := math.Float32frombits(binary.LittleEndian.Uint32(active[off : off+4]))
			d := math.Float32frombits(binary.LittleEndian.Uint32(delta[off : off+4]))
			merged := math.Float32bits(w + scale*d)
			binary.LittleEndian.PutUint32(active[off:off+4], merged)
		}
	}
}

type trackedBaseLayer struct {
	name        string
	dtype       TensorDtype
	activeBuf   []byte
	shadowClean []byte // pre-allocated pinned clean shadow buffer for O(1) zero-GC copy/restore
	cleanDigest [32]byte
	touched     bool
}

// ShadowStats reports live hot-swap latency, state, and 0-ulp restoration verification counts.
type ShadowStats struct {
	ModelID                string
	State                  ShadowState
	ActiveAdapterID        string
	TouchedLayerCount      int
	TotalLayerCount        int
	CleanBaseMerkleRoot    [32]byte
	TotalMounts            uint64
	TotalZeroULPRestores   uint64
	LastSwitchDuration     time.Duration
}

// CleanBaseWeightShadow manages GPU base-model clean weight hot-standby snapshots
// (ADR-0047 §2 L3 Pool-C/D & Deliverable 5).
//
// Rather than unloading user LoRAs via non-associative floating-point subtraction
// `W_merged - scale*(B@A)` (which leaves 1..4 ulp rounding residue that accumulates across
// orders and causes IVC_STEP_SAMPLE_V1 deterministic step verification false slashing),
// CleanBaseWeightShadow snapshots ONLY the modified layers' exact pre-mount bytes into
// pre-allocated shadow buffers and restores them bit-for-bit (`0-ulp`) with cryptographic
// digest verification in < 15ms!
type CleanBaseWeightShadow struct {
	modelID         string
	cleanMerkleRoot [32]byte
	sortedNames     []string

	mu                   sync.Mutex
	state                ShadowState
	activeAdapterID      string
	layers               map[string]*trackedBaseLayer
	touchedOrder         []*trackedBaseLayer
	totalMounts          uint64
	totalZeroULPRestores uint64
	lastSwitchDuration   time.Duration
}

// NewCleanBaseWeightShadow registers the immutable clean diffusion base model layers,
// pre-allocates shadow buffers, and locks the golden per-layer SHA-256 digests + Merkle root.
func NewCleanBaseWeightShadow(modelID string, baseLayers map[string]BaseLayerTensor) (*CleanBaseWeightShadow, error) {
	if modelID == "" || len(baseLayers) == 0 {
		return nil, fmt.Errorf("lorahotswap: modelID and non-empty baseLayers are required")
	}
	names := make([]string, 0, len(baseLayers))
	for name := range baseLayers {
		names = append(names, name)
	}
	sort.Strings(names)

	tracked := make(map[string]*trackedBaseLayer, len(baseLayers))
	merkleLeaves := make([][]byte, 0, len(names))

	for _, name := range names {
		spec := baseLayers[name]
		elemW, err := dtypeElemWidth(spec.Dtype)
		if err != nil {
			return nil, err
		}
		if len(spec.ActiveWeights) == 0 || len(spec.ActiveWeights)%elemW != 0 {
			return nil, fmt.Errorf("%w: layer %q len=%d elemW=%d", ErrLayerAlignmentInvalid, name, len(spec.ActiveWeights), elemW)
		}
		digest := sha256.Sum256(spec.ActiveWeights)
		shadowBuf := make([]byte, len(spec.ActiveWeights))
		copy(shadowBuf, spec.ActiveWeights)

		tracked[name] = &trackedBaseLayer{
			name:        name,
			dtype:       spec.Dtype,
			activeBuf:   spec.ActiveWeights,
			shadowClean: shadowBuf,
			cleanDigest: digest,
		}
		leaf := dispatch.HashFields("TRUEOPEN_BASE_LAYER_LEAF_V1", []byte(name), digest[:])
		merkleLeaves = append(merkleLeaves, leaf[:])
	}

	var root [32]byte
	copy(root[:], dispatch.MerkleRootV1(DomainCleanBaseModelMerkleV1, merkleLeaves))

	return &CleanBaseWeightShadow{
		modelID:         modelID,
		cleanMerkleRoot: root,
		sortedNames:     names,
		state:           StateCleanReady,
		layers:          tracked,
		touchedOrder:    make([]*trackedBaseLayer, 0, len(tracked)),
	}, nil
}

// Stats returns a snapshot of the state machine and golden base model Merkle root.
func (s *CleanBaseWeightShadow) Stats() ShadowStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ShadowStats{
		ModelID:              s.modelID,
		State:                s.state,
		ActiveAdapterID:      s.activeAdapterID,
		TouchedLayerCount:    len(s.touchedOrder),
		TotalLayerCount:      len(s.layers),
		CleanBaseMerkleRoot:  s.cleanMerkleRoot,
		TotalMounts:          s.totalMounts,
		TotalZeroULPRestores: s.totalZeroULPRestores,
		LastSwitchDuration:   s.lastSwitchDuration,
	}
}

// MountLoRA snapshots clean shadow copies of target layers and fuses deltas onto ActiveWeights.
// Requires StateCleanReady.
func (s *CleanBaseWeightShadow) MountLoRA(adapterID string, deltas []LoRALayerDelta) (time.Duration, error) {
	started := time.Now()
	if adapterID == "" {
		return 0, fmt.Errorf("lorahotswap: adapterID is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state == StateQuarantined {
		return 0, ErrShadowQuarantined
	}
	if s.state == StateLoRAMounted {
		return 0, ErrLoRAAlreadyMounted
	}
	if err := s.mountLocked(adapterID, deltas); err != nil {
		return 0, err
	}
	d := time.Since(started)
	s.lastSwitchDuration = d
	return d, nil
}

// UnmountLoRA restores all modified layers directly from their pre-mount clean shadow snapshots,
// cryptographically verifies 0-ulp bit-exact equality against golden clean digests, and transitions
// back to StateCleanReady (or StateQuarantined if external memory corruption is detected).
func (s *CleanBaseWeightShadow) UnmountLoRA() (time.Duration, error) {
	started := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state == StateQuarantined {
		return 0, ErrShadowQuarantined
	}
	if err := s.unmountLocked(); err != nil {
		return 0, err
	}
	d := time.Since(started)
	s.lastSwitchDuration = d
	return d, nil
}

// SwitchLoRA atomically unmounts any active user LoRA (verifying 0-ulp clean restoration)
// and mounts nextAdapterID (or returns to clean base model when nextAdapterID == "" / len(deltas) == 0)
// within a single < 15ms critical section.
func (s *CleanBaseWeightShadow) SwitchLoRA(nextAdapterID string, deltas []LoRALayerDelta) (time.Duration, error) {
	started := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state == StateQuarantined {
		return 0, ErrShadowQuarantined
	}
	if s.state == StateLoRAMounted {
		if err := s.unmountLocked(); err != nil {
			return 0, err
		}
	}
	if nextAdapterID != "" && len(deltas) > 0 {
		if err := s.mountLocked(nextAdapterID, deltas); err != nil {
			return 0, err
		}
	}
	d := time.Since(started)
	s.lastSwitchDuration = d
	return d, nil
}

// VerifyFullModelZeroULP performs an exhaustive bit-exact (0-ulp) digest & Merkle root audit
// across ALL base model layers while in StateCleanReady.
func (s *CleanBaseWeightShadow) VerifyFullModelZeroULP() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state == StateQuarantined {
		return ErrShadowQuarantined
	}
	if s.state == StateLoRAMounted {
		return fmt.Errorf("lorahotswap: cannot assert clean base digests while LoRA %q is mounted", s.activeAdapterID)
	}

	merkleLeaves := make([][]byte, 0, len(s.sortedNames))
	for _, name := range s.sortedNames {
		l := s.layers[name]
		got := sha256.Sum256(l.activeBuf)
		if got != l.cleanDigest {
			s.state = StateQuarantined
			return fmt.Errorf("%w: full audit detected drift in layer %q", ErrShadowQuarantined, name)
		}
		leaf := dispatch.HashFields("TRUEOPEN_BASE_LAYER_LEAF_V1", []byte(name), got[:])
		merkleLeaves = append(merkleLeaves, leaf[:])
	}
	var gotRoot [32]byte
	copy(gotRoot[:], dispatch.MerkleRootV1(DomainCleanBaseModelMerkleV1, merkleLeaves))
	if gotRoot != s.cleanMerkleRoot {
		s.state = StateQuarantined
		return ErrShadowQuarantined
	}
	return nil
}

// ReloadCleanBaseWeights recovers from StateQuarantined only after fresh golden weights matching
// the original CleanBaseMerkleRoot are reloaded into every layer.
func (s *CleanBaseWeightShadow) ReloadCleanBaseWeights(freshWeights map[string][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, name := range s.sortedNames {
		l := s.layers[name]
		fresh, ok := freshWeights[name]
		if !ok || len(fresh) != len(l.activeBuf) {
			return fmt.Errorf("lorahotswap: missing or mismatched reload layer %q", name)
		}
		if sha256.Sum256(fresh) != l.cleanDigest {
			return fmt.Errorf("lorahotswap: reload weights for layer %q do not match golden clean digest", name)
		}
	}
	for _, name := range s.sortedNames {
		l := s.layers[name]
		copy(l.activeBuf, freshWeights[name])
		copy(l.shadowClean, freshWeights[name])
		l.touched = false
	}
	s.touchedOrder = s.touchedOrder[:0]
	s.activeAdapterID = ""
	s.state = StateCleanReady
	return nil
}

func (s *CleanBaseWeightShadow) mountLocked(adapterID string, deltas []LoRALayerDelta) error {
	// Pre-validate every delta before touching any weight buffer.
	for _, d := range deltas {
		l, ok := s.layers[d.LayerName]
		if !ok {
			return fmt.Errorf("%w: %q", ErrUnknownBaseLayer, d.LayerName)
		}
		if len(d.DeltaBytes) != len(l.activeBuf) {
			return fmt.Errorf("%w: layer %q got %d want %d", ErrLayerByteSizeMismatch, d.LayerName, len(d.DeltaBytes), len(l.activeBuf))
		}
	}

	// Snapshot clean bytes once per unique touched layer (verifying clean digest before mutation!)
	// and support multi-LoRA composition when multiple deltas target the same layer.
	for _, d := range deltas {
		l := s.layers[d.LayerName]
		if !l.touched {
			if sha256.Sum256(l.activeBuf) != l.cleanDigest {
				s.state = StateQuarantined
				return fmt.Errorf("%w: pre-mount corruption detected on layer %q", ErrShadowQuarantined, l.name)
			}
			copy(l.shadowClean, l.activeBuf)
			l.touched = true
			s.touchedOrder = append(s.touchedOrder, l)
		}
		scale := d.Scale
		if scale == 0 {
			scale = 1.0
		}
		applyInPlaceDelta(l.dtype, l.activeBuf, d.DeltaBytes, scale)
	}

	s.activeAdapterID = adapterID
	s.state = StateLoRAMounted
	s.totalMounts++
	return nil
}

func (s *CleanBaseWeightShadow) unmountLocked() error {
	if s.state == StateCleanReady && len(s.touchedOrder) == 0 {
		return nil
	}
	for _, l := range s.touchedOrder {
		copy(l.activeBuf, l.shadowClean)
		// Cryptographically verify 0-ulp bit-exact restoration against golden cleanDigest!
		if sha256.Sum256(l.activeBuf) != l.cleanDigest {
			s.state = StateQuarantined
			return fmt.Errorf("%w: post-restore digest mismatch on layer %q", ErrShadowQuarantined, l.name)
		}
		l.touched = false
	}
	s.touchedOrder = s.touchedOrder[:0]
	s.activeAdapterID = ""
	s.state = StateCleanReady
	s.totalZeroULPRestores++
	return nil
}
