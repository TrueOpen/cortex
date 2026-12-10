package segmentring

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"runtime"
	"strconv"

	"github.com/TrueOpen/wire/dispatch"
)

const (
	// GDNLayers is the 48-layer fp32 GatedDeltaNet recurrent state depth in 64-layer Qwen3.8-27B.
	GDNLayers = 48
	// CausalConv1DTaps is the 4-tap causal 1D convolution width, requiring up to 3 prefix input rows.
	CausalConv1DTaps = 4
	// ConvPrefixCols is the maximum number of preceding rows X_in[a-3..a-1] encapsulated per segment.
	ConvPrefixCols = CausalConv1DTaps - 1

	DomainBoundaryCapsuleV1 = "TRUEOPEN_BOUNDARY_CAPSULE_V1"
	DomainGDNCkptV1         = "TRUEOPEN_GDN_CKPT_V1"
	DomainConvTailV1        = "TRUEOPEN_CONV_TAIL_V1"

	// Canonical SLPBCP1\x00 (112B) and SLPEOS1\x00 (64B) special Merkle leaf sizes.
	BCapLeafBytes = 112
	EOSLeafBytes  = 64

	FinishReasonLength  uint32 = 0
	FinishReasonStopEOS uint32 = 1

	columnLeafWirePrefix = "SLPCOL1\x00"
)

var (
	// SLPMerkleNodeKey is the canonical keyed-BLAKE3 internal node key (`blake3("merkle-node/v2.2")`)
	// shared across `anchor-offchain/engine/slp2_common.py` and `go_verifier/opening_check.go`.
	SLPMerkleNodeKey = dispatch.BLAKE3Sum256([]byte("merkle-node/v2.2"))

	// BCapLeafMagic is the 8-byte header of the 112-byte prepended boundary capsule leaf (`index = 0`).
	BCapLeafMagic = [8]byte{'S', 'L', 'P', 'B', 'C', 'P', '1', 0}
	// EOSLeafMagic is the 8-byte header of the 64-byte terminal EOS leaf (`index = 1 + base_n`).
	EOSLeafMagic = [8]byte{'S', 'L', 'P', 'E', 'O', 'S', '1', 0}

	defaultQwen38LinearLayers = buildDefaultQwen38LinearLayers()

	ErrInvalidSegmentOpening = errors.New("segmentring: invalid segment opening")
	ErrCapsuleContinuity     = errors.New("segmentring: boundary capsule hash discontinuity")
)

func buildDefaultQwen38LinearLayers() [GDNLayers]int {
	var out [GDNLayers]int
	idx := 0
	for l := 0; l < 64 && idx < GDNLayers; l++ {
		if l%4 != 3 {
			out[idx] = l
			idx++
		}
	}
	return out
}

// DefaultQwen38LinearLayerIndices returns a fresh copy of the 48 linear-attention global layer
// indices (`l % 4 != 3` across 64 layers: `[0, 1, 2, 4, 5, 6, ..., 60, 61, 62]`).
func DefaultQwen38LinearLayerIndices() []int {
	out := make([]int, GDNLayers)
	copy(out, defaultQwen38LinearLayers[:])
	return out
}

// SLPLeafHash computes the canonical unkeyed BLAKE3 leaf digest (`slp2_common.py:leaf_hash`).
func SLPLeafHash(raw []byte) [32]byte {
	return dispatch.BLAKE3Sum256(raw)
}

// SLPNodeHash computes the canonical keyed BLAKE3 internal node digest under `merkle-node/v2.2`
// (`slp2_common.py:node_hash`, `go_verifier/opening_check.go:slpNodeHash`).
func SLPNodeHash(left, right [32]byte) [32]byte {
	var buf [64]byte
	copy(buf[0:32], left[:])
	copy(buf[32:64], right[:])
	return dispatch.BLAKE3Keyed(SLPMerkleNodeKey, buf[:])
}

// SLPTreeDepth returns `ceil(log2(nLeaves))` (`0` when `nLeaves <= 1`), matching `slpTreeDepth`.
func SLPTreeDepth(nLeaves int) int {
	if nLeaves <= 1 {
		return 0
	}
	return bits.Len(uint(nLeaves - 1))
}

// BuildSLPMerkleLevels constructs all levels of the `merkle-node/v2.2` BLAKE3 Merkle tree
// (with odd-level `ZERO32` right-padding, matching `merkle_levels_cpu` in `slp2_common.py`).
func BuildSLPMerkleLevels(digests [][32]byte) ([][][32]byte, [32]byte) {
	if len(digests) == 0 {
		return nil, [32]byte{}
	}
	levels := [][][32]byte{append([][32]byte(nil), digests...)}
	for len(levels[len(levels)-1]) > 1 {
		cur := levels[len(levels)-1]
		if len(cur)%2 == 1 {
			cur = append(cur, [32]byte{})
			levels[len(levels)-1] = cur
		}
		nxt := make([][32]byte, len(cur)/2)
		for i := 0; i < len(cur); i += 2 {
			nxt[i/2] = SLPNodeHash(cur[i], cur[i+1])
		}
		levels = append(levels, nxt)
	}
	return levels, levels[len(levels)-1][0]
}

// SLPMerklePath extracts the fixed-depth sibling hashes for `idx` from `levels`.
func SLPMerklePath(levels [][][32]byte, idx int) [][32]byte {
	if len(levels) <= 1 {
		return nil
	}
	out := make([][32]byte, 0, len(levels)-1)
	for lv := 0; lv < len(levels)-1; lv++ {
		sib := idx ^ 1
		var h [32]byte
		if sib < len(levels[lv]) {
			h = levels[lv][sib]
		}
		out = append(out, h)
		idx >>= 1
	}
	return out
}

// SLPMerklePathHex formats `SLPMerklePath` as 64-character lowercase hex strings.
func SLPMerklePathHex(levels [][][32]byte, idx int) []string {
	path := SLPMerklePath(levels, idx)
	out := make([]string, len(path))
	for i, h := range path {
		out[i] = hex.EncodeToString(h[:])
	}
	return out
}

// VerifySLPMerklePath verifies `leafBytes` at `index` against `root` under `merkle-node/v2.2`,
// byte-for-byte identical to `go_verifier/opening_check.go:slpVerifyMerklePath`.
func VerifySLPMerklePath(leafBytes []byte, index int, path [][32]byte, root [32]byte, nLeaves int) bool {
	if index < 0 || index >= nLeaves || len(path) != SLPTreeDepth(nLeaves) {
		return false
	}
	h := SLPLeafHash(leafBytes)
	idx := index
	for _, sib := range path {
		if idx%2 == 0 {
			h = SLPNodeHash(h, sib)
		} else {
			h = SLPNodeHash(sib, h)
		}
		idx >>= 1
	}
	return h == root
}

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

// BCapLeaf represents the decoded 112-byte `SLPBCP1\x00` prepended Boundary Capsule leaf (`index = 0`).
type BCapLeaf struct {
	SegmentIndex        uint32
	StartTokenPos       uint32
	StartGDNCkptHash    [32]byte
	StartConvTailHash   [32]byte
	BoundaryCapsuleRoot [32]byte
}

// EncodeBCapLeaf encodes the canonical 112-byte `SLPBCP1\x00` prepended Boundary Capsule leaf
// (`slp_segment.py:encode_bcap_leaf`, `go_verifier/mst2d.go:decodeBCapLeaf`).
func EncodeBCapLeaf(
	segmentIndex uint32,
	startTokenPos uint32,
	startGDNCkptHash [32]byte,
	startConvTailHash [32]byte,
	boundaryCapsuleRoot [32]byte,
) [BCapLeafBytes]byte {
	var out [BCapLeafBytes]byte
	copy(out[0:8], BCapLeafMagic[:])
	binary.BigEndian.PutUint32(out[8:12], segmentIndex)
	binary.BigEndian.PutUint32(out[12:16], startTokenPos)
	copy(out[16:48], startGDNCkptHash[:])
	copy(out[48:80], startConvTailHash[:])
	copy(out[80:112], boundaryCapsuleRoot[:])
	return out
}

// DecodeBCapLeaf decodes and validates a 112-byte `SLPBCP1\x00` leaf.
func DecodeBCapLeaf(raw []byte) (BCapLeaf, error) {
	var out BCapLeaf
	if len(raw) != BCapLeafBytes || [8]byte(raw[0:8]) != BCapLeafMagic {
		return out, fmt.Errorf("%w: malformed SLPBCP1 boundary capsule leaf", ErrInvalidSegmentOpening)
	}
	out.SegmentIndex = binary.BigEndian.Uint32(raw[8:12])
	out.StartTokenPos = binary.BigEndian.Uint32(raw[12:16])
	copy(out.StartGDNCkptHash[:], raw[16:48])
	copy(out.StartConvTailHash[:], raw[48:80])
	copy(out.BoundaryCapsuleRoot[:], raw[80:112])
	return out, nil
}

// EOSLeaf represents the decoded 64-byte `SLPEOS1\x00` terminal EOS leaf (`index = 1 + base_n`).
type EOSLeaf struct {
	TaskID            [32]byte
	SegmentIndex      uint32
	EndTokenPos       uint32
	EOSTokenID        uint32
	FinishReasonCode  uint32
	TotalStreamTokens uint64
}

// EncodeEOSLeaf encodes the canonical 64-byte `SLPEOS1\x00` terminal EOS leaf
// (`slp_segment.py:encode_eos_leaf`, `go_verifier/mst2d.go:decodeEOSLeaf`).
func EncodeEOSLeaf(
	taskID [32]byte,
	segmentIndex uint32,
	endTokenPos uint32,
	eosTokenID uint32,
	finishReasonCode uint32,
	totalStreamTokens uint64,
) [EOSLeafBytes]byte {
	var out [EOSLeafBytes]byte
	copy(out[0:8], EOSLeafMagic[:])
	copy(out[8:40], taskID[:])
	binary.BigEndian.PutUint32(out[40:44], segmentIndex)
	binary.BigEndian.PutUint32(out[44:48], endTokenPos)
	binary.BigEndian.PutUint32(out[48:52], eosTokenID)
	binary.BigEndian.PutUint32(out[52:56], finishReasonCode)
	binary.BigEndian.PutUint64(out[56:64], totalStreamTokens)
	return out
}

// DecodeEOSLeaf decodes and validates a 64-byte `SLPEOS1\x00` leaf.
func DecodeEOSLeaf(raw []byte) (EOSLeaf, error) {
	var out EOSLeaf
	if len(raw) != EOSLeafBytes || [8]byte(raw[0:8]) != EOSLeafMagic {
		return out, fmt.Errorf("%w: malformed SLPEOS1 terminal EOS leaf", ErrInvalidSegmentOpening)
	}
	copy(out.TaskID[:], raw[8:40])
	out.SegmentIndex = binary.BigEndian.Uint32(raw[40:44])
	out.EndTokenPos = binary.BigEndian.Uint32(raw[44:48])
	out.EOSTokenID = binary.BigEndian.Uint32(raw[48:52])
	out.FinishReasonCode = binary.BigEndian.Uint32(raw[52:56])
	out.TotalStreamTokens = binary.BigEndian.Uint64(raw[56:64])
	return out, nil
}

// BoundaryCapsule encapsulates a deep-copied, self-contained snapshot of:
//  1. S_a: fp32 GatedDeltaNet recurrent state across all linear-attention layers (48 layers in Qwen3.8-27B)
//  2. X_in[max(a-3,0)..a-1]: bf16 3-row 4-tap causal_conv1d `xin_tail` across all linear-attention layers
//
// Byte-for-byte aligned with `bls12_compute_1208/anchor-offchain/engine/slp_segment.py` and
// `bls12_compute_1208/go_verifier/opening_check.go`.
type BoundaryCapsule struct {
	// LinearLayerIndices lists global linear-attention layer indices in ascending order.
	// When empty, defaults to DefaultQwen38LinearLayerIndices() (48 linear layers in 64-layer Qwen3.8-27B).
	LinearLayerIndices []int
	GDNLayerStates     [GDNLayers][]byte
	ConvTailByLayer    [GDNLayers][]byte
	ConvTailCols       [ConvPrefixCols][]byte
}

// NewZeroBoundaryCapsule returns the canonical initial ZERO_STATE capsule required for SegmentIndex 0.
func NewZeroBoundaryCapsule() BoundaryCapsule {
	return BoundaryCapsule{}
}

// NewLinearBoundaryCapsule constructs a BoundaryCapsule with explicit global linear-attention layer indices,
// per-layer fp32 GDN recurrent state tensors (`st`), and per-layer bf16 `causal_conv1d` tail tensors (`xin_tail`).
func NewLinearBoundaryCapsule(linLayerIndices []int, gdnStates [][]byte, convTails [][]byte) (BoundaryCapsule, error) {
	var c BoundaryCapsule
	if len(linLayerIndices) > GDNLayers {
		return c, fmt.Errorf("segmentring: linear layer count %d exceeds max %d", len(linLayerIndices), GDNLayers)
	}
	if len(gdnStates) != len(linLayerIndices) || len(convTails) != len(linLayerIndices) {
		return c, fmt.Errorf("segmentring: linear layer count %d != states (%d) / convTails (%d)",
			len(linLayerIndices), len(gdnStates), len(convTails))
	}
	if len(linLayerIndices) > 0 {
		c.LinearLayerIndices = append([]int(nil), linLayerIndices...)
	}
	for i := range linLayerIndices {
		if len(gdnStates[i]) > 0 {
			cp := make([]byte, len(gdnStates[i]))
			copy(cp, gdnStates[i])
			c.GDNLayerStates[i] = cp
		}
		if len(convTails[i]) > 0 {
			cp := make([]byte, len(convTails[i]))
			copy(cp, convTails[i])
			c.ConvTailByLayer[i] = cp
		}
	}
	return c, nil
}

// NewBoundaryCapsule constructs a 48-linear-layer BoundaryCapsule by strictly deep-copying all 48 GDN
// layer states and the 3 causal_conv1d prefix columns across all 48 linear-attention layers.
func NewBoundaryCapsule(gdnLayers [GDNLayers][]byte, convTail [ConvPrefixCols][]byte) BoundaryCapsule {
	var c BoundaryCapsule
	for i := 0; i < GDNLayers; i++ {
		if len(gdnLayers[i]) > 0 {
			cp := make([]byte, len(gdnLayers[i]))
			copy(cp, gdnLayers[i])
			c.GDNLayerStates[i] = cp
		}
	}
	var joinedTail []byte
	for i := 0; i < ConvPrefixCols; i++ {
		if len(convTail[i]) > 0 {
			cp := make([]byte, len(convTail[i]))
			copy(cp, convTail[i])
			c.ConvTailCols[i] = cp
			joinedTail = append(joinedTail, convTail[i]...)
		}
	}
	if len(joinedTail) > 0 {
		for i := 0; i < GDNLayers; i++ {
			cp := make([]byte, len(joinedTail))
			copy(cp, joinedTail)
			c.ConvTailByLayer[i] = cp
		}
	}
	return c
}

// EffectiveLinearLayers returns the global layer indices of the capsule's linear-attention layers.
func (c BoundaryCapsule) EffectiveLinearLayers() []int {
	if len(c.LinearLayerIndices) > 0 {
		limit := len(c.LinearLayerIndices)
		if limit > GDNLayers {
			limit = GDNLayers
		}
		return c.LinearLayerIndices[:limit]
	}
	return defaultQwen38LinearLayers[:]
}

func (c BoundaryCapsule) convTailForSlot(slot int) []byte {
	if slot >= 0 && slot < GDNLayers && len(c.ConvTailByLayer[slot]) > 0 {
		return c.ConvTailByLayer[slot]
	}
	var total int
	for i := 0; i < ConvPrefixCols; i++ {
		total += len(c.ConvTailCols[i])
	}
	if total == 0 {
		return nil
	}
	out := make([]byte, 0, total)
	for i := 0; i < ConvPrefixCols; i++ {
		out = append(out, c.ConvTailCols[i]...)
	}
	return out
}

// DeepClone creates an isolated deep copy of the BoundaryCapsule.
func (c BoundaryCapsule) DeepClone() BoundaryCapsule {
	var out BoundaryCapsule
	if len(c.LinearLayerIndices) > 0 {
		out.LinearLayerIndices = append([]int(nil), c.LinearLayerIndices...)
	}
	for i := 0; i < GDNLayers; i++ {
		if len(c.GDNLayerStates[i]) > 0 {
			cp := make([]byte, len(c.GDNLayerStates[i]))
			copy(cp, c.GDNLayerStates[i])
			out.GDNLayerStates[i] = cp
		}
		if len(c.ConvTailByLayer[i]) > 0 {
			cp := make([]byte, len(c.ConvTailByLayer[i]))
			copy(cp, c.ConvTailByLayer[i])
			out.ConvTailByLayer[i] = cp
		}
	}
	for i := 0; i < ConvPrefixCols; i++ {
		if len(c.ConvTailCols[i]) > 0 {
			cp := make([]byte, len(c.ConvTailCols[i]))
			copy(cp, c.ConvTailCols[i])
			out.ConvTailCols[i] = cp
		}
	}
	return out
}

// Zeroize deterministically wipes all GDN layer slices and causal_conv1d tail buffers in place.
func (c *BoundaryCapsule) Zeroize() {
	if c == nil {
		return
	}
	for i := 0; i < GDNLayers; i++ {
		Zeroize(c.GDNLayerStates[i])
		c.GDNLayerStates[i] = nil
		Zeroize(c.ConvTailByLayer[i])
		c.ConvTailByLayer[i] = nil
	}
	for i := 0; i < ConvPrefixCols; i++ {
		Zeroize(c.ConvTailCols[i])
		c.ConvTailCols[i] = nil
	}
	c.LinearLayerIndices = nil
}

// IsZeroGDN reports whether all GDN layer states are empty or all-zero.
func (c BoundaryCapsule) IsZeroGDN() bool {
	for i := 0; i < GDNLayers; i++ {
		if !allZeroSlice(c.GDNLayerStates[i]) {
			return false
		}
	}
	return true
}

// IsZeroConvTail reports whether all causal_conv1d tail buffers are empty or all-zero.
func (c BoundaryCapsule) IsZeroConvTail() bool {
	for i := 0; i < GDNLayers; i++ {
		if !allZeroSlice(c.ConvTailByLayer[i]) {
			return false
		}
	}
	for i := 0; i < ConvPrefixCols; i++ {
		if !allZeroSlice(c.ConvTailCols[i]) {
			return false
		}
	}
	return true
}

// GDNCkptHash computes the canonical `TRUEOPEN_GDN_CKPT_V1` digest at `tokenPos`,
// byte-for-byte identical to `slp_segment.py:compute_gdn_ckpt_hash` and `go_verifier/opening_check.go`:
//   - `tokenPos == 0` -> `dispatch.ZeroGDNStateHash`
//   - `tokenPos > 0`  -> `HashFields("TRUEOPEN_GDN_CKPT_V1", u32be(tokenPos), u32be(layer_0), blake3(state_0), ...)`
func (c BoundaryCapsule) GDNCkptHash(tokenPos uint32) [32]byte {
	if tokenPos == 0 {
		return dispatch.ZeroGDNStateHash
	}
	linLayers := c.EffectiveLinearLayers()
	if len(linLayers) == 0 {
		return dispatch.ZeroGDNStateHash
	}
	digests := make([][32]byte, len(linLayers))
	parts := make([][]byte, 0, 1+2*len(linLayers))
	parts = append(parts, dispatch.Uint32(tokenPos))
	for i, layerIdx := range linLayers {
		digests[i] = dispatch.BLAKE3Sum256(c.GDNLayerStates[i])
		parts = append(parts, dispatch.Uint32(uint32(layerIdx)), digests[i][:])
	}
	return dispatch.HashFields(DomainGDNCkptV1, parts...)
}

// ConvTailHash computes the canonical `TRUEOPEN_CONV_TAIL_V1` digest at `tokenPos`,
// byte-for-byte identical to `slp_segment.py:compute_conv_tail_hash` and `go_verifier/opening_check.go`:
//   - `tokenPos == 0` -> `dispatch.ZeroConvTailHash`
//   - `tokenPos > 0`  -> `HashFields("TRUEOPEN_CONV_TAIL_V1", u32be(tokenPos), u32be(layer_0), blake3(xin_tail_0), ...)`
func (c BoundaryCapsule) ConvTailHash(tokenPos uint32) [32]byte {
	if tokenPos == 0 {
		return dispatch.ZeroConvTailHash
	}
	linLayers := c.EffectiveLinearLayers()
	if len(linLayers) == 0 {
		return dispatch.ZeroConvTailHash
	}
	digests := make([][32]byte, len(linLayers))
	parts := make([][]byte, 0, 1+2*len(linLayers))
	parts = append(parts, dispatch.Uint32(tokenPos))
	for i, layerIdx := range linLayers {
		digests[i] = dispatch.BLAKE3Sum256(c.convTailForSlot(i))
		parts = append(parts, dispatch.Uint32(uint32(layerIdx)), digests[i][:])
	}
	return dispatch.HashFields(DomainConvTailV1, parts...)
}

// CapsuleTreeLevels builds the `2 * len(linLayers)` `merkle-node/v2.2` BLAKE3 Merkle tree
// of `[st_0..st_{L-1}, xin_tail_0..xin_tail_{L-1}]` when `startTokenPos > 0`.
func (c BoundaryCapsule) CapsuleTreeLevels(startTokenPos uint32) ([][]byte, [][][32]byte, [32]byte) {
	linLayers := c.EffectiveLinearLayers()
	if startTokenPos == 0 || len(linLayers) == 0 {
		return nil, nil, [32]byte{}
	}
	nCap := 2 * len(linLayers)
	rawLeaves := make([][]byte, nCap)
	digests := make([][32]byte, nCap)
	for i := range linLayers {
		st := c.GDNLayerStates[i]
		rawLeaves[i] = st
		digests[i] = SLPLeafHash(st)

		tl := c.convTailForSlot(i)
		rawLeaves[len(linLayers)+i] = tl
		digests[len(linLayers)+i] = SLPLeafHash(tl)
	}
	levels, treeRoot := BuildSLPMerkleLevels(digests)
	return rawLeaves, levels, treeRoot
}

// BoundaryCapsuleRoot computes the canonical `TRUEOPEN_BOUNDARY_CAPSULE_V1` root,
// byte-for-byte identical to `slp_segment.py:build_boundary_capsule` and `go_verifier/opening_check.go:1816,1911`:
//   - `startTokenPos == 0` -> 3 fields: `(u32be(0), ZERO_GDN_STATE_HASH, ZERO_CONV_TAIL_HASH)`
//   - `startTokenPos > 0`  -> 4 fields: `(u32be(startTokenPos), gdnHash, convHash, capsuleTreeRoot)`
func (c BoundaryCapsule) BoundaryCapsuleRoot(startTokenPos uint32) [32]byte {
	linLayers := c.EffectiveLinearLayers()
	if startTokenPos == 0 || len(linLayers) == 0 {
		gdnZero := dispatch.ZeroGDNStateHash
		convZero := dispatch.ZeroConvTailHash
		return dispatch.HashFields(
			DomainBoundaryCapsuleV1,
			dispatch.Uint32(startTokenPos),
			gdnZero[:],
			convZero[:],
		)
	}
	gdnH := c.GDNCkptHash(startTokenPos)
	convH := c.ConvTailHash(startTokenPos)
	_, _, treeRoot := c.CapsuleTreeLevels(startTokenPos)
	return dispatch.HashFields(
		DomainBoundaryCapsuleV1,
		dispatch.Uint32(startTokenPos),
		gdnH[:],
		convH[:],
		treeRoot[:],
	)
}

// CapsuleRoot aliases BoundaryCapsuleRoot for clear call-site intent.
func (c BoundaryCapsule) CapsuleRoot(startTokenPos uint32) [32]byte {
	return c.BoundaryCapsuleRoot(startTokenPos)
}

// ToBoundaryCapsuleJSON materializes the canonical `boundary_capsule` opening JSON record
// expected by `go_verifier/opening_check.go:1821-1914` and `slp_segment.py:verify_boundary_capsule`.
func (c BoundaryCapsule) ToBoundaryCapsuleJSON(startTokenPos uint32) (map[string]any, [32]byte, [32]byte, [32]byte) {
	linLayers := c.EffectiveLinearLayers()
	if startTokenPos == 0 || len(linLayers) == 0 {
		gdnH := dispatch.ZeroGDNStateHash
		convH := dispatch.ZeroConvTailHash
		root := c.BoundaryCapsuleRoot(startTokenPos)
		return map[string]any{
			"start_token_pos":  int(startTokenPos),
			"tail_len":         0,
			"n_capsule_leaves": 0,
			"root":             hex.EncodeToString(root[:]),
			"leaves":           []any{},
		}, root, gdnH, convH
	}
	tailLen := int(startTokenPos)
	if tailLen > ConvPrefixCols {
		tailLen = ConvPrefixCols
	}
	gdnH := c.GDNCkptHash(startTokenPos)
	convH := c.ConvTailHash(startTokenPos)
	rawLeaves, levels, treeRoot := c.CapsuleTreeLevels(startTokenPos)
	root := dispatch.HashFields(
		DomainBoundaryCapsuleV1,
		dispatch.Uint32(startTokenPos),
		gdnH[:],
		convH[:],
		treeRoot[:],
	)
	leavesJSON := make([]any, len(rawLeaves))
	for idx, payload := range rawLeaves {
		kind := "st"
		layer := linLayers[idx%len(linLayers)]
		if idx >= len(linLayers) {
			kind = "xin_tail"
		}
		leavesJSON[idx] = map[string]any{
			"index":     idx,
			"kind":      kind,
			"layer":     layer,
			"bytes_b64": base64.StdEncoding.EncodeToString(payload),
			"path":      SLPMerklePathHex(levels, idx),
		}
	}
	return map[string]any{
		"start_token_pos":  int(startTokenPos),
		"tail_len":         tailLen,
		"n_capsule_leaves": len(rawLeaves),
		"tree_root":        hex.EncodeToString(treeRoot[:]),
		"root":             hex.EncodeToString(root[:]),
		"leaves":           leavesJSON,
	}, root, gdnH, convH
}

// ByteSize returns the raw byte footprint of the encapsulated tensors.
func (c BoundaryCapsule) ByteSize() uint64 {
	var total uint64
	hasPerLayerConv := false
	for i := 0; i < GDNLayers; i++ {
		total += uint64(len(c.GDNLayerStates[i]))
		if len(c.ConvTailByLayer[i]) > 0 {
			total += uint64(len(c.ConvTailByLayer[i]))
			hasPerLayerConv = true
		}
	}
	if !hasPerLayerConv {
		for i := 0; i < ConvPrefixCols; i++ {
			total += uint64(len(c.ConvTailCols[i]))
		}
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

// RawLeafBytes frames a TokenColumn into deterministic raw bytes for BLAKE3 `SLPLeafHash`.
func (t TokenColumn) RawLeafBytes(taskID [32]byte) []byte {
	out := make([]byte, 0, 8+32+4+4+48+4+len(t.AnchorData))
	out = append(out, columnLeafWirePrefix...)
	out = append(out, taskID[:]...)
	out = append(out, dispatch.Uint32(t.TokenPos)...)
	out = append(out, dispatch.Uint32(t.TokenID)...)
	out = append(out, t.KVCommitment[:]...)
	out = append(out, dispatch.Uint32(uint32(len(t.AnchorData)))...)
	out = append(out, t.AnchorData...)
	return out
}

// LeafDigest computes the BLAKE3 (`merkle-node/v2.2` leaf) digest of this token column.
func (t TokenColumn) LeafDigest(taskID [32]byte) [32]byte {
	return SLPLeafHash(t.RawLeafBytes(taskID))
}

func decodeRawTokenColumnLeaf(raw []byte, wantTaskID [32]byte) (TokenColumn, error) {
	var col TokenColumn
	const minLen = 8 + 32 + 4 + 4 + 48 + 4
	if len(raw) < minLen || string(raw[0:8]) != columnLeafWirePrefix {
		return col, fmt.Errorf("%w: malformed SLPCOL1 column leaf", ErrInvalidSegmentOpening)
	}
	if !bytes.Equal(raw[8:40], wantTaskID[:]) {
		return col, fmt.Errorf("%w: column leaf task_id mismatch", ErrInvalidSegmentOpening)
	}
	col.TokenPos = binary.BigEndian.Uint32(raw[40:44])
	col.TokenID = binary.BigEndian.Uint32(raw[44:48])
	copy(col.KVCommitment[:], raw[48:96])
	aLen := binary.BigEndian.Uint32(raw[96:100])
	if uint64(100)+uint64(aLen) != uint64(len(raw)) {
		return col, fmt.Errorf("%w: column leaf anchor length mismatch", ErrInvalidSegmentOpening)
	}
	if aLen > 0 {
		col.AnchorData = make([]byte, aLen)
		copy(col.AnchorData, raw[100:])
	}
	return col, nil
}

// SegmentOpening is the self-contained segment evidence package (header + deep-copied boundary
// capsule + token columns / slp9 base anchor leaves) serialized as a standard `SLPOPN\x02\n`
// container and ChaCha20-Poly1305 encrypted at rest in the SegmentRingBuffer.
type SegmentOpening struct {
	Header           dispatch.SubStreamSegmentHeader
	Capsule          BoundaryCapsule
	Columns          []TokenColumn
	BaseLeaves       [][]byte
	EOSTokenID       uint32
	HasEOSTokenID    bool
	FinishReasonCode uint32
	OpeningDoc       map[string]any
}

// EffectiveEOSTokenID returns the terminal EOS token ID committed in the 64-byte `SLPEOS1\x00` leaf.
func (o SegmentOpening) EffectiveEOSTokenID() uint32 {
	if o.HasEOSTokenID || o.EOSTokenID != 0 {
		return o.EOSTokenID
	}
	if len(o.Columns) > 0 {
		return o.Columns[len(o.Columns)-1].TokenID
	}
	return 0
}

// EffectiveFinishReasonCode returns the finish_reason_code for `SLPEOS1\x00` (defaults to FinishReasonStopEOS).
func (o SegmentOpening) EffectiveFinishReasonCode() uint32 {
	if o.FinishReasonCode != 0 {
		return o.FinishReasonCode
	}
	return FinishReasonStopEOS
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
	for i := range o.BaseLeaves {
		Zeroize(o.BaseLeaves[i])
		o.BaseLeaves[i] = nil
	}
	o.BaseLeaves = nil
	o.OpeningDoc = nil
}

// RawMerkleLeaves returns the exact ordered raw byte leaves of seg_k:
//   - Leaf 0          : 112-byte `SLPBCP1\x00` prepended Boundary Capsule leaf
//   - Leaves 1..baseN : `BaseLeaves[0..baseN-1]` (when populated) or `Columns[0..R-1]` raw leaves
//   - Leaf 1+baseN    : 64-byte `SLPEOS1\x00` terminal EOS leaf iff `Header.HasEOS == true`
func (o SegmentOpening) RawMerkleLeaves() [][]byte {
	h := o.Header
	baseCount := len(o.Columns)
	if len(o.BaseLeaves) > 0 {
		baseCount = len(o.BaseLeaves)
	}
	total := 1 + baseCount
	if h.HasEOS {
		total++
	}
	out := make([][]byte, 0, total)
	bcap := EncodeBCapLeaf(h.SegmentIndex, h.StartTokenPos, h.StartGDNCkptHash, h.StartConvTailHash, h.BoundaryCapsuleRoot)
	bcapSlice := make([]byte, BCapLeafBytes)
	copy(bcapSlice, bcap[:])
	out = append(out, bcapSlice)

	if len(o.BaseLeaves) > 0 {
		for _, bl := range o.BaseLeaves {
			out = append(out, bl)
		}
	} else {
		for _, col := range o.Columns {
			out = append(out, col.RawLeafBytes(h.TaskID))
		}
	}

	if h.HasEOS {
		eos := EncodeEOSLeaf(h.TaskID, h.SegmentIndex, h.EndTokenPos, o.EffectiveEOSTokenID(), o.EffectiveFinishReasonCode(), uint64(h.EndTokenPos))
		eosSlice := make([]byte, EOSLeafBytes)
		copy(eosSlice, eos[:])
		out = append(out, eosSlice)
	}
	return out
}

// MerkleLeaves returns the ordered BLAKE3 leaf digests (`SLPLeafHash`) of `RawMerkleLeaves()`.
func (o SegmentOpening) MerkleLeaves() [][32]byte {
	raw := o.RawMerkleLeaves()
	digests := make([][32]byte, len(raw))
	for i, b := range raw {
		digests[i] = SLPLeafHash(b)
	}
	return digests
}

// ComputeSegmentMerkleRoot folds `MerkleLeaves()` under the canonical `merkle-node/v2.2` keyed-BLAKE3 tree.
func (o SegmentOpening) ComputeSegmentMerkleRoot() [32]byte {
	_, root := BuildSLPMerkleLevels(o.MerkleLeaves())
	return root
}

// ProveLeafInclusion constructs the exact `merkle-node/v2.2` BLAKE3 sibling proof for `leafIdx`
// (`0` = 112B `SLPBCP1\x00` leaf, `1..baseN` = base leaves, `1+baseN` = optional 64B `SLPEOS1\x00` leaf).
func (o SegmentOpening) ProveLeafInclusion(leafIdx int) ([]byte, [][32]byte, error) {
	raw := o.RawMerkleLeaves()
	if leafIdx < 0 || leafIdx >= len(raw) {
		return nil, nil, fmt.Errorf("%w: leaf index %d out of bounds (len=%d)", ErrInvalidSegmentOpening, leafIdx, len(raw))
	}
	digests := make([][32]byte, len(raw))
	for i, b := range raw {
		digests[i] = SLPLeafHash(b)
	}
	levels, _ := BuildSLPMerkleLevels(digests)
	return raw[leafIdx], SLPMerklePath(levels, leafIdx), nil
}

// VerifyStandalone performs complete standalone cryptographic verification of seg_k
// WITHOUT requiring any bytes from seg_{k-1}:
//  1. Validates token span [a, b) (1 <= b-a <= 256) and AuditWorkTokens == b-a;
//  2. Enforces Segment 0 ZERO_STATE invariants and EOS placement rules;
//  3. Verifies encapsulated (S_a, X_in[a-3..a-1]) BLAKE3 commitments match StartGDNCkptHash & StartConvTailHash;
//  4. Verifies BoundaryCapsuleRoot matches 3-field (pos==0) or 4-field (pos>0) Capsule.BoundaryCapsuleRoot;
//  5. Verifies 112B `SLPBCP1\x00` leaf 0, base leaves, and optional 64B `SLPEOS1\x00` terminal leaf
//     reproduce `Header.SegmentMerkleRoot` under `merkle-node/v2.2` keyed BLAKE3.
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
	if (h.SegmentIndex == 0) != (h.StartTokenPos == 0) {
		return fmt.Errorf("%w: segment_index=%d <=> start_token_pos=%d invariant violated", ErrInvalidSegmentOpening, h.SegmentIndex, h.StartTokenPos)
	}
	var zero [32]byte
	if h.SegmentIndex == 0 {
		if h.PrevSegHash != zero {
			return fmt.Errorf("%w: segment 0 prev_seg_hash must be zero", ErrInvalidSegmentOpening)
		}
		if h.StartGDNCkptHash != dispatch.ZeroGDNStateHash {
			return fmt.Errorf("%w: segment 0 start_gdn_ckpt_hash must be ZeroGDNStateHash", ErrInvalidSegmentOpening)
		}
		if h.StartConvTailHash != dispatch.ZeroConvTailHash {
			return fmt.Errorf("%w: segment 0 start_conv_tail_hash must be ZeroConvTailHash", ErrInvalidSegmentOpening)
		}
	} else if h.PrevSegHash == zero {
		return fmt.Errorf("%w: segment %d missing prev_seg_hash", ErrInvalidSegmentOpening, h.SegmentIndex)
	}

	gotGDN := o.Capsule.GDNCkptHash(h.StartTokenPos)
	if gotGDN != h.StartGDNCkptHash {
		return fmt.Errorf("%w: capsule GDN state hash mismatch", ErrCapsuleContinuity)
	}
	gotConv := o.Capsule.ConvTailHash(h.StartTokenPos)
	if gotConv != h.StartConvTailHash {
		return fmt.Errorf("%w: capsule conv1d tail hash mismatch", ErrCapsuleContinuity)
	}
	gotCapRoot := o.Capsule.BoundaryCapsuleRoot(h.StartTokenPos)
	if gotCapRoot != h.BoundaryCapsuleRoot {
		return fmt.Errorf("%w: boundary_capsule_root mismatch", ErrInvalidSegmentOpening)
	}

	if len(o.BaseLeaves) == 0 && len(o.Columns) == 0 && o.OpeningDoc != nil {
		return o.verifySparseOpeningDocLeaves()
	}

	if len(o.BaseLeaves) == 0 {
		if uint32(len(o.Columns)) != span {
			return fmt.Errorf("%w: column count %d != span %d", ErrInvalidSegmentOpening, len(o.Columns), span)
		}
		for i, col := range o.Columns {
			wantPos := h.StartTokenPos + uint32(i)
			if col.TokenPos != wantPos {
				return fmt.Errorf("%w: column %d token_pos=%d != %d", ErrInvalidSegmentOpening, i, col.TokenPos, wantPos)
			}
		}
	}

	rawLeaves := o.RawMerkleLeaves()
	bcapDec, err := DecodeBCapLeaf(rawLeaves[0])
	if err != nil {
		return err
	}
	if bcapDec.SegmentIndex != h.SegmentIndex ||
		bcapDec.StartTokenPos != h.StartTokenPos ||
		bcapDec.StartGDNCkptHash != h.StartGDNCkptHash ||
		bcapDec.StartConvTailHash != h.StartConvTailHash ||
		bcapDec.BoundaryCapsuleRoot != h.BoundaryCapsuleRoot {
		return fmt.Errorf("%w: SLPBCP1 leaf disagrees with SubStreamSegmentHeader", ErrInvalidSegmentOpening)
	}
	if h.HasEOS {
		eosDec, err := DecodeEOSLeaf(rawLeaves[len(rawLeaves)-1])
		if err != nil {
			return err
		}
		if eosDec.TaskID != h.TaskID ||
			eosDec.SegmentIndex != h.SegmentIndex ||
			eosDec.EndTokenPos != h.EndTokenPos ||
			eosDec.EOSTokenID != o.EffectiveEOSTokenID() ||
			eosDec.TotalStreamTokens != uint64(h.EndTokenPos) {
			return fmt.Errorf("%w: SLPEOS1 leaf disagrees with SubStreamSegmentHeader", ErrInvalidSegmentOpening)
		}
	}

	digests := make([][32]byte, len(rawLeaves))
	for i, b := range rawLeaves {
		digests[i] = SLPLeafHash(b)
	}
	levels, root := BuildSLPMerkleLevels(digests)
	if root != h.SegmentMerkleRoot {
		return fmt.Errorf("%w: segment_merkle_root mismatch", ErrInvalidSegmentOpening)
	}

	for _, checkIdx := range []int{0, len(rawLeaves) - 1} {
		path := SLPMerklePath(levels, checkIdx)
		if !VerifySLPMerklePath(rawLeaves[checkIdx], checkIdx, path, h.SegmentMerkleRoot, len(rawLeaves)) {
			return fmt.Errorf("%w: BLAKE3 merkle-node/v2.2 proof failed at leaf %d", ErrInvalidSegmentOpening, checkIdx)
		}
	}
	return nil
}

func (o SegmentOpening) verifySparseOpeningDocLeaves() error {
	h := o.Header
	commList, ok := o.OpeningDoc["committed"].([]any)
	if !ok || len(commList) == 0 {
		return fmt.Errorf("%w: missing committed leaves in OpeningDoc", ErrInvalidSegmentOpening)
	}
	var maxIdx int
	var pathDepth int = -1
	var sawBCap, sawEOS bool
	type parsedItem struct {
		idx  int
		kind string
		raw  []byte
		path [][32]byte
	}
	items := make([]parsedItem, 0, len(commList))
	for _, entry := range commList {
		m, ok := entry.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: malformed committed entry", ErrInvalidSegmentOpening)
		}
		idxU, okI := jsonAnyToUint64(m["index"])
		kind, _ := m["kind"].(string)
		b64Str, okB := m["bytes_b64"].(string)
		if !okI || !okB || idxU > math.MaxInt32 {
			return fmt.Errorf("%w: invalid committed leaf index/bytes_b64", ErrInvalidSegmentOpening)
		}
		rawBytes, err := base64.StdEncoding.DecodeString(b64Str)
		if err != nil {
			return fmt.Errorf("%w: invalid committed base64: %v", ErrInvalidSegmentOpening, err)
		}
		var pathStrs []string
		switch pv := m["path"].(type) {
		case []string:
			pathStrs = pv
		case []any:
			pathStrs = make([]string, len(pv))
			for pi, ps := range pv {
				s, ok := ps.(string)
				if !ok {
					return fmt.Errorf("%w: non-string sibling hash in path", ErrInvalidSegmentOpening)
				}
				pathStrs[pi] = s
			}
		default:
			return fmt.Errorf("%w: missing committed leaf path", ErrInvalidSegmentOpening)
		}
		if pathDepth < 0 {
			pathDepth = len(pathStrs)
		} else if len(pathStrs) != pathDepth {
			return fmt.Errorf("%w: inconsistent committed path depth", ErrInvalidSegmentOpening)
		}
		path := make([][32]byte, len(pathStrs))
		for pi, s := range pathStrs {
			sib, err := parseHex32Field(s, "committed.path")
			if err != nil {
				return err
			}
			path[pi] = sib
		}
		idx := int(idxU)
		if idx > maxIdx {
			maxIdx = idx
		}
		if kind == "bcap" {
			if idx != 0 {
				return fmt.Errorf("%w: SLPBCP1 leaf must sit at index 0", ErrInvalidSegmentOpening)
			}
			bcapDec, err := DecodeBCapLeaf(rawBytes)
			if err != nil {
				return err
			}
			if bcapDec.SegmentIndex != h.SegmentIndex ||
				bcapDec.StartTokenPos != h.StartTokenPos ||
				bcapDec.StartGDNCkptHash != h.StartGDNCkptHash ||
				bcapDec.StartConvTailHash != h.StartConvTailHash ||
				bcapDec.BoundaryCapsuleRoot != h.BoundaryCapsuleRoot {
				return fmt.Errorf("%w: SLPBCP1 leaf disagrees with SubStreamSegmentHeader", ErrInvalidSegmentOpening)
			}
			sawBCap = true
		} else if kind == "eos" {
			eosDec, err := DecodeEOSLeaf(rawBytes)
			if err != nil {
				return err
			}
			if eosDec.TaskID != h.TaskID ||
				eosDec.SegmentIndex != h.SegmentIndex ||
				eosDec.EndTokenPos != h.EndTokenPos ||
				eosDec.EOSTokenID != o.EffectiveEOSTokenID() ||
				eosDec.TotalStreamTokens != uint64(h.EndTokenPos) {
				return fmt.Errorf("%w: SLPEOS1 leaf disagrees with SubStreamSegmentHeader", ErrInvalidSegmentOpening)
			}
			sawEOS = true
		}
		items = append(items, parsedItem{idx: idx, kind: kind, raw: rawBytes, path: path})
	}
	if !sawBCap {
		return fmt.Errorf("%w: missing prepended SLPBCP1 leaf", ErrInvalidSegmentOpening)
	}
	if h.HasEOS != sawEOS {
		return fmt.Errorf("%w: HasEOS=%v disagrees with SLPEOS1 presence=%v", ErrInvalidSegmentOpening, h.HasEOS, sawEOS)
	}
	nLeaves := 1 << uint(pathDepth)
	if maxIdx+1 > nLeaves {
		return fmt.Errorf("%w: leaf index %d exceeds path depth %d", ErrInvalidSegmentOpening, maxIdx, pathDepth)
	}
	for _, it := range items {
		if !VerifySLPMerklePath(it.raw, it.idx, it.path, h.SegmentMerkleRoot, nLeaves) {
			return fmt.Errorf("%w: merkle-node/v2.2 inclusion proof failed for leaf %d (%s)", ErrInvalidSegmentOpening, it.idx, it.kind)
		}
	}
	return nil
}

// SubStreamHeaderToMap converts dispatch.SubStreamSegmentHeader to the canonical JSON dictionary
// expected by `slp_segment.py:SubStreamSegmentHeader` and `go_verifier:parseSubStreamHeaderFromMap`.
func SubStreamHeaderToMap(h dispatch.SubStreamSegmentHeader) map[string]any {
	dig := h.Digest()
	return map[string]any{
		"task_id":               hex.EncodeToString(h.TaskID[:]),
		"segment_index":         h.SegmentIndex,
		"is_prefill":            h.IsPrefill,
		"start_token_pos":       h.StartTokenPos,
		"end_token_pos":         h.EndTokenPos,
		"fee_micro":             h.FeeMicro,
		"audit_work_tokens":     h.AuditWorkTokens,
		"boundary_capsule_root": hex.EncodeToString(h.BoundaryCapsuleRoot[:]),
		"segment_merkle_root":   hex.EncodeToString(h.SegmentMerkleRoot[:]),
		"prev_seg_hash":         hex.EncodeToString(h.PrevSegHash[:]),
		"start_gdn_ckpt_hash":   hex.EncodeToString(h.StartGDNCkptHash[:]),
		"end_gdn_ckpt_hash":     hex.EncodeToString(h.EndGDNCkptHash[:]),
		"start_conv_tail_hash":  hex.EncodeToString(h.StartConvTailHash[:]),
		"end_conv_tail_hash":    hex.EncodeToString(h.EndConvTailHash[:]),
		"cum_kv_mmr_root":       hex.EncodeToString(h.CumKVMMRRoot[:]),
		"has_eos":               h.HasEOS,
		"segment_digest":        hex.EncodeToString(dig[:]),
	}
}

func jsonAnyToUint64(v any) (uint64, bool) {
	switch tv := v.(type) {
	case uint64:
		return tv, true
	case uint32:
		return uint64(tv), true
	case int:
		if tv < 0 {
			return 0, false
		}
		return uint64(tv), true
	case int64:
		if tv < 0 {
			return 0, false
		}
		return uint64(tv), true
	case float64:
		if tv < 0 || tv > float64(math.MaxUint64) || tv != math.Floor(tv) {
			return 0, false
		}
		return uint64(tv), true
	case json.Number:
		u, err := strconv.ParseUint(tv.String(), 10, 64)
		return u, err == nil
	default:
		return 0, false
	}
}

func parseHex32Field(v any, name string) ([32]byte, error) {
	var out [32]byte
	s, ok := v.(string)
	if !ok || len(s) != 64 {
		return out, fmt.Errorf("%w: %s must be 64 hex chars", ErrInvalidSegmentOpening, name)
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("%w: %s invalid hex", ErrInvalidSegmentOpening, name)
	}
	copy(out[:], b)
	return out, nil
}

// ParseSubStreamHeaderFromMap reconstructs and verifies `dispatch.SubStreamSegmentHeader` from a decoded JSON map.
func ParseSubStreamHeaderFromMap(m map[string]any) (dispatch.SubStreamSegmentHeader, error) {
	var h dispatch.SubStreamSegmentHeader
	var err error
	if h.TaskID, err = parseHex32Field(m["task_id"], "task_id"); err != nil {
		return h, err
	}
	segIdx, ok1 := jsonAnyToUint64(m["segment_index"])
	startPos, ok2 := jsonAnyToUint64(m["start_token_pos"])
	endPos, ok3 := jsonAnyToUint64(m["end_token_pos"])
	feeMicro, ok4 := jsonAnyToUint64(m["fee_micro"])
	workToks, ok5 := jsonAnyToUint64(m["audit_work_tokens"])
	isPref, ok6 := m["is_prefill"].(bool)
	hasEOS, ok7 := m["has_eos"].(bool)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 ||
		segIdx > math.MaxUint32 || startPos > math.MaxUint32 || endPos > math.MaxUint32 {
		return h, fmt.Errorf("%w: malformed substream_segment numeric/boolean fields", ErrInvalidSegmentOpening)
	}
	h.SegmentIndex = uint32(segIdx)
	h.IsPrefill = isPref
	h.StartTokenPos = uint32(startPos)
	h.EndTokenPos = uint32(endPos)
	h.FeeMicro = feeMicro
	h.AuditWorkTokens = workToks
	h.HasEOS = hasEOS

	for _, fld := range []struct {
		k   string
		dst *[32]byte
	}{
		{"boundary_capsule_root", &h.BoundaryCapsuleRoot},
		{"segment_merkle_root", &h.SegmentMerkleRoot},
		{"prev_seg_hash", &h.PrevSegHash},
		{"start_gdn_ckpt_hash", &h.StartGDNCkptHash},
		{"end_gdn_ckpt_hash", &h.EndGDNCkptHash},
		{"start_conv_tail_hash", &h.StartConvTailHash},
		{"end_conv_tail_hash", &h.EndConvTailHash},
		{"cum_kv_mmr_root", &h.CumKVMMRRoot},
	} {
		val, err := parseHex32Field(m[fld.k], fld.k)
		if err != nil {
			return h, err
		}
		*fld.dst = val
	}
	if sdRaw, has := m["segment_digest"]; has && sdRaw != nil {
		wantSD, err := parseHex32Field(sdRaw, "segment_digest")
		if err != nil || h.Digest() != wantSD {
			return h, fmt.Errorf("%w: substream_segment.segment_digest mismatch", ErrInvalidSegmentOpening)
		}
	}
	return h, nil
}

// ToSLPOPNDocument assembles the opening JSON tree ready for `EncodeSLPOPNV2`.
func (o SegmentOpening) ToSLPOPNDocument() (map[string]any, error) {
	h := o.Header
	segMap := SubStreamHeaderToMap(h)
	capMap, _, _, _ := o.Capsule.ToBoundaryCapsuleJSON(h.StartTokenPos)

	if o.OpeningDoc != nil {
		doc := make(map[string]any, len(o.OpeningDoc)+2)
		for k, v := range o.OpeningDoc {
			doc[k] = v
		}
		doc["substream_segment"] = segMap
		if h.StartTokenPos > 0 {
			doc["boundary_capsule"] = capMap
		}
		return doc, nil
	}

	rawLeaves := o.RawMerkleLeaves()
	digests := make([][32]byte, len(rawLeaves))
	for i, b := range rawLeaves {
		digests[i] = SLPLeafHash(b)
	}
	levels, _ := BuildSLPMerkleLevels(digests)
	span := int(h.EndTokenPos - h.StartTokenPos)

	committed := make([]any, 0, len(rawLeaves))
	committed = append(committed, map[string]any{
		"index":     0,
		"kind":      "bcap",
		"layer":     0,
		"token":     0,
		"bytes_b64": base64.StdEncoding.EncodeToString(rawLeaves[0]),
		"path":      SLPMerklePathHex(levels, 0),
	})
	baseCount := len(rawLeaves) - 1
	if h.HasEOS {
		baseCount--
	}
	for i := 0; i < baseCount; i++ {
		idx := 1 + i
		kind := "col"
		if len(o.BaseLeaves) > 0 {
			kind = "base"
		}
		committed = append(committed, map[string]any{
			"index":     idx,
			"kind":      kind,
			"layer":     0,
			"token":     i,
			"bytes_b64": base64.StdEncoding.EncodeToString(rawLeaves[idx]),
			"path":      SLPMerklePathHex(levels, idx),
		})
	}
	if h.HasEOS {
		eosIdx := len(rawLeaves) - 1
		committed = append(committed, map[string]any{
			"index":     eosIdx,
			"kind":      "eos",
			"layer":     0,
			"token":     span - 1,
			"bytes_b64": base64.StdEncoding.EncodeToString(rawLeaves[eosIdx]),
			"path":      SLPMerklePathHex(levels, eosIdx),
		})
	}

	doc := map[string]any{
		"fmt":               "anc2-q35",
		"opening_fmt":       "o2",
		"rows":              span,
		"prompt_tokens":     0,
		"positions":         []int{0},
		"committed":         committed,
		"substream_segment": segMap,
		"boundary_capsule":  capMap,
	}
	var hasConvCols bool
	for i := 0; i < ConvPrefixCols; i++ {
		if len(o.Capsule.ConvTailCols[i]) > 0 {
			hasConvCols = true
			break
		}
	}
	if hasConvCols {
		colsB64 := make([]string, ConvPrefixCols)
		for i := 0; i < ConvPrefixCols; i++ {
			colsB64[i] = base64.StdEncoding.EncodeToString(o.Capsule.ConvTailCols[i])
		}
		doc["conv_tail_cols_b64"] = colsB64
	}
	return doc, nil
}

// MarshalSLPOPNV2 serializes SegmentOpening into a standard zlib-compressed `SLPOPN\x02\n` container.
func (o SegmentOpening) MarshalSLPOPNV2() ([]byte, error) {
	doc, err := o.ToSLPOPNDocument()
	if err != nil {
		return nil, err
	}
	return EncodeSLPOPNV2(doc, true)
}

// MarshalBinary serializes SegmentOpening as a standard `SLPOPN\x02\n` container
// (replacing the legacy custom `"TOSG"` framing).
func (o SegmentOpening) MarshalBinary() ([]byte, error) {
	return o.MarshalSLPOPNV2()
}

// UnmarshalSegmentOpening deserializes a SegmentOpening from a `SLPOPN\x02\n` container.
func UnmarshalSegmentOpening(raw []byte) (SegmentOpening, error) {
	var out SegmentOpening
	if !IsCompactSLPOPN(raw) {
		return out, fmt.Errorf("%w: expected SLPOPN container header", ErrInvalidSegmentOpening)
	}
	doc, err := DecodeSLPOPNV2(raw)
	if err != nil {
		return out, err
	}
	segMap, ok := doc["substream_segment"].(map[string]any)
	if !ok {
		return out, fmt.Errorf("%w: missing substream_segment object", ErrInvalidSegmentOpening)
	}
	hdr, err := ParseSubStreamHeaderFromMap(segMap)
	if err != nil {
		return out, err
	}
	out.Header = hdr

	if hdr.StartTokenPos > 0 {
		capMap, ok := doc["boundary_capsule"].(map[string]any)
		if !ok {
			return out, fmt.Errorf("%w: non-initial segment missing boundary_capsule", ErrInvalidSegmentOpening)
		}
		leavesAny, ok := capMap["leaves"].([]any)
		if !ok || len(leavesAny)%2 != 0 {
			return out, fmt.Errorf("%w: malformed boundary_capsule.leaves", ErrInvalidSegmentOpening)
		}
		nLin := len(leavesAny) / 2
		if nLin > GDNLayers {
			return out, fmt.Errorf("%w: boundary_capsule linear layers %d > %d", ErrInvalidSegmentOpening, nLin, GDNLayers)
		}
		linIndices := make([]int, nLin)
		for ci, item := range leavesAny {
			lm, ok := item.(map[string]any)
			if !ok {
				return out, fmt.Errorf("%w: malformed boundary_capsule leaf %d", ErrInvalidSegmentOpening, ci)
			}
			layU, okL := jsonAnyToUint64(lm["layer"])
			b64Str, okB := lm["bytes_b64"].(string)
			if !okL || !okB {
				return out, fmt.Errorf("%w: malformed boundary_capsule leaf %d fields", ErrInvalidSegmentOpening, ci)
			}
			rawLeaf, err := base64.StdEncoding.DecodeString(b64Str)
			if err != nil {
				return out, fmt.Errorf("%w: invalid base64 in boundary_capsule leaf %d", ErrInvalidSegmentOpening, ci)
			}
			if ci < nLin {
				linIndices[ci] = int(layU)
				out.Capsule.GDNLayerStates[ci] = rawLeaf
			} else {
				slot := ci - nLin
				if int(layU) != linIndices[slot] {
					return out, fmt.Errorf("%w: boundary_capsule xin_tail layer mismatch", ErrInvalidSegmentOpening)
				}
				out.Capsule.ConvTailByLayer[slot] = rawLeaf
			}
		}
		out.Capsule.LinearLayerIndices = linIndices
	}
	if colsRaw, has := doc["conv_tail_cols_b64"].([]any); has && len(colsRaw) == ConvPrefixCols {
		for i := 0; i < ConvPrefixCols; i++ {
			if s, ok := colsRaw[i].(string); ok && s != "" {
				dec, err := base64.StdEncoding.DecodeString(s)
				if err == nil {
					out.Capsule.ConvTailCols[i] = dec
				}
			}
		}
	}

	commList, ok := doc["committed"].([]any)
	if !ok || len(commList) == 0 {
		return out, fmt.Errorf("%w: missing committed leaves in SLPOPN", ErrInvalidSegmentOpening)
	}
	var cols []TokenColumn
	var baseLeaves [][]byte
	isFullSLP9 := doc["free"] != nil

	for _, item := range commList {
		lm, ok := item.(map[string]any)
		if !ok {
			return out, fmt.Errorf("%w: malformed committed leaf object", ErrInvalidSegmentOpening)
		}
		kind, _ := lm["kind"].(string)
		b64Str, okB := lm["bytes_b64"].(string)
		if !okB {
			return out, fmt.Errorf("%w: committed leaf missing bytes_b64", ErrInvalidSegmentOpening)
		}
		rawLeaf, err := base64.StdEncoding.DecodeString(b64Str)
		if err != nil {
			return out, fmt.Errorf("%w: committed leaf invalid base64", ErrInvalidSegmentOpening)
		}
		switch kind {
		case "bcap":
			if _, err := DecodeBCapLeaf(rawLeaf); err != nil {
				return out, err
			}
		case "eos":
			eosDec, err := DecodeEOSLeaf(rawLeaf)
			if err != nil {
				return out, err
			}
			out.EOSTokenID = eosDec.EOSTokenID
			out.HasEOSTokenID = true
			out.FinishReasonCode = eosDec.FinishReasonCode
		case "col":
			col, err := decodeRawTokenColumnLeaf(rawLeaf, hdr.TaskID)
			if err != nil {
				return out, err
			}
			cols = append(cols, col)
		case "base":
			baseLeaves = append(baseLeaves, rawLeaf)
		default:
			if !isFullSLP9 {
				baseLeaves = append(baseLeaves, rawLeaf)
			}
		}
	}
	if len(cols) > 0 {
		out.Columns = cols
	} else if len(baseLeaves) > 0 {
		out.BaseLeaves = baseLeaves
	}
	if isFullSLP9 {
		out.OpeningDoc = doc
	}
	return out, nil
}
