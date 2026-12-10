package kvmirror

import (
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
)

const (
	// DefaultSharedPrefixCacheBytes is the 24.0 GiB Pool-A host memory budget for SharedPrefixKVCache.
	DefaultSharedPrefixCacheBytes uint64 = 24 << 30
	// PrefixBlockTokens is the 16-token prefix KV block granularity.
	PrefixBlockTokens = 16
	// GDNHotSnapshotStrideTokens is the mandatory 512-token boundary granularity for GDN state snapshots.
	GDNHotSnapshotStrideTokens uint32 = 512
	// DefaultMaxGDNHotSnapshots caps hot GDN recurrent state snapshots at 64 (~9.6 GB in production).
	DefaultMaxGDNHotSnapshots = 64

	DomainSharedPrefixBlockV1 = "TRUEOPEN_SHARED_PREFIX_BLOCK_V1"
	DomainGDNHotSnapshotV1    = "TRUEOPEN_GDN_HOT_SNAPSHOT_V1"
)

var (
	ErrInvalidGDNSnapshotStride  = errors.New("kvmirror: GDN snapshot tokenCount must be a positive multiple of 512")
	ErrSharedPrefixCacheOversize = errors.New("kvmirror: entry exceeds SharedPrefixKVCache max capacity")
	ErrAllPrefixEntriesPinned    = errors.New("kvmirror: cannot evict enough unpinned entries in SharedPrefixKVCache")
	ErrAllGDNSnapshotsPinned     = errors.New("kvmirror: all 64 GDN snapshot slots are actively ref-pinned")
)

func sha256Concat(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}

// ComputeTenantBlockKey computes the tenant-isolated prefix block hash:
//
//	BlockKey = SHA256(framed(DomainSharedPrefixBlockV1, tenant_id, model_id, prev_block_key, token_block_16))
//
// preventing cross-tenant prefix cache timing / hit-detection side-channel attacks.
func ComputeTenantBlockKey(tenantID, modelID string, prevBlockKey [32]byte, tokenBlock16 [PrefixBlockTokens]uint32) [32]byte {
	var zeroSalt [32]byte
	return ComputeSaltedTenantBlockKey(zeroSalt, tenantID, modelID, prevBlockKey, tokenBlock16)
}

// ComputeSaltedTenantBlockKey adds an optional node-local secret salt on top of length-framed
// (tenant_id, model_id, prev_block_key, token_block_16) so external callers cannot even
// precompute hash bucket collisions across tenants.
func ComputeSaltedTenantBlockKey(nodeSalt [32]byte, tenantID, modelID string, prevBlockKey [32]byte, tokenBlock16 [PrefixBlockTokens]uint32) [32]byte {
	var tokBytes [PrefixBlockTokens * 4]byte
	for i, tok := range tokenBlock16 {
		binary.BigEndian.PutUint32(tokBytes[i*4:(i+1)*4], tok)
	}
	var zeroSalt [32]byte
	if nodeSalt == zeroSalt {
		return dispatch.HashFields(
			DomainSharedPrefixBlockV1,
			[]byte(tenantID),
			[]byte(modelID),
			prevBlockKey[:],
			tokBytes[:],
		)
	}
	return dispatch.HashFields(
		DomainSharedPrefixBlockV1,
		nodeSalt[:],
		[]byte(tenantID),
		[]byte(modelID),
		prevBlockKey[:],
		tokBytes[:],
	)
}

// PrefixKVBlock holds 16 tokens of full-attention bf16 K||V and 16 BLS12-381 row commitments C_t.
type PrefixKVBlock struct {
	BlockKey    [32]byte
	Tokens      [PrefixBlockTokens]uint32
	KVBF16      []byte
	Commitments [PrefixBlockTokens][48]byte
}

type cachedPrefixBlock struct {
	key         [32]byte
	tokens      [PrefixBlockTokens]uint32
	kvBF16      []byte
	commitments [PrefixBlockTokens][48]byte
	byteSize    uint64
	pinCount    int
	lruElem     *list.Element // element in blockLRU (front = MRU, back = LRU)
}

// GDNHotSnapshot holds a 512-token aligned recurrent GatedDeltaNet + causal_conv1d checkpoint.
type GDNHotSnapshot struct {
	SnapshotKey [32]byte
	TokenCount  uint32
	Capsule     segmentring.BoundaryCapsule
}

type cachedGDNSnapshot struct {
	key        [32]byte
	tokenCount uint32
	capsule    segmentring.BoundaryCapsule
	byteSize   uint64
	refCount   int
	lruElem    *list.Element // element in gdnLRU (front = MRU, back = LRU)
}

// SharedPrefixKVCacheConfig configures the cross-request tenant-isolated LRU pool.
type SharedPrefixKVCacheConfig struct {
	MaxBytes        uint64
	KVBytesPerToken uint64
	MaxGDNSnapshots int
	NodeSalt        [32]byte
}

// SharedPrefixKVStats reports live usage, hit/miss counters, and GDN snapshot stats.
type SharedPrefixKVStats struct {
	MaxBytes             uint64
	UsedBytes            uint64
	CachedKVBlocks       int
	PinnedKVBlocks       int
	CachedGDNSnapshots   int
	PinnedGDNSnapshots   int
	MaxGDNSnapshots      int
	BlockHits            uint64
	BlockMisses          uint64
	EvictedKVBlocks      uint64
	GDNHits              uint64
	GDNMisses            uint64
	EvictedGDNSnapshots  uint64
}

// SharedPrefixKVCache is the physically isolated 24 GiB cross-request prefix LRU cache
// with cryptographic tenant isolation and 512-tok ref-counted GDN hot state snapshots (<= 64).
// Churn or evictions in SharedPrefixKVCache NEVER touch InFlightKVRing!
type SharedPrefixKVCache struct {
	maxBytes        uint64
	kvBytesPerBlock uint64
	maxGDNSnapshots int
	nodeSalt        [32]byte

	mu        sync.Mutex
	usedBytes uint64

	blocks   map[[32]byte]*cachedPrefixBlock
	blockLRU *list.List

	gdnSnaps map[[32]byte]*cachedGDNSnapshot
	gdnLRU   *list.List

	blockHits   uint64
	blockMisses uint64
	evictedKV   uint64
	gdnHits     uint64
	gdnMisses   uint64
	evictedGDN  uint64
}

// NewSharedPrefixKVCache creates a tenant-isolated SharedPrefixKVCache.
func NewSharedPrefixKVCache(cfg SharedPrefixKVCacheConfig) (*SharedPrefixKVCache, error) {
	maxB := cfg.MaxBytes
	if maxB == 0 {
		maxB = DefaultSharedPrefixCacheBytes
	}
	kvPerTok := cfg.KVBytesPerToken
	if kvPerTok == 0 {
		kvPerTok = DefaultBF16KVBytesPerToken
	}
	maxGDN := cfg.MaxGDNSnapshots
	if maxGDN <= 0 {
		maxGDN = DefaultMaxGDNHotSnapshots
	}
	return &SharedPrefixKVCache{
		maxBytes:        maxB,
		kvBytesPerBlock: kvPerTok * PrefixBlockTokens,
		maxGDNSnapshots: maxGDN,
		nodeSalt:        cfg.NodeSalt,
		blocks:          make(map[[32]byte]*cachedPrefixBlock),
		blockLRU:        list.New(),
		gdnSnaps:        make(map[[32]byte]*cachedGDNSnapshot),
		gdnLRU:          list.New(),
	}, nil
}

// BlockKey computes the cache's tenant-isolated salted BlockKey for one 16-token block.
func (c *SharedPrefixKVCache) BlockKey(tenantID, modelID string, prevBlockKey [32]byte, tokenBlock16 [PrefixBlockTokens]uint32) [32]byte {
	return ComputeSaltedTenantBlockKey(c.nodeSalt, tenantID, modelID, prevBlockKey, tokenBlock16)
}

// GDNSnapshotKey computes the tenant-isolated key for a 512-token aligned GDN state snapshot.
func (c *SharedPrefixKVCache) GDNSnapshotKey(tenantID, modelID string, prefixEndBlockKey [32]byte, tokenCount uint32) ([32]byte, error) {
	if tokenCount == 0 || tokenCount%GDNHotSnapshotStrideTokens != 0 {
		return [32]byte{}, fmt.Errorf("%w: got %d", ErrInvalidGDNSnapshotStride, tokenCount)
	}
	return dispatch.HashFields(
		DomainGDNHotSnapshotV1,
		c.nodeSalt[:],
		[]byte(tenantID),
		[]byte(modelID),
		prefixEndBlockKey[:],
		dispatch.Uint32(tokenCount),
	), nil
}

// Stats snapshots live SharedPrefixKVCache counters.
func (c *SharedPrefixKVCache) Stats() SharedPrefixKVStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	pinnedKV := 0
	for _, b := range c.blocks {
		if b.pinCount > 0 {
			pinnedKV++
		}
	}
	pinnedGDN := 0
	for _, g := range c.gdnSnaps {
		if g.refCount > 0 {
			pinnedGDN++
		}
	}
	return SharedPrefixKVStats{
		MaxBytes:            c.maxBytes,
		UsedBytes:           c.usedBytes,
		CachedKVBlocks:      len(c.blocks),
		PinnedKVBlocks:      pinnedKV,
		CachedGDNSnapshots:  len(c.gdnSnaps),
		PinnedGDNSnapshots:  pinnedGDN,
		MaxGDNSnapshots:     c.maxGDNSnapshots,
		BlockHits:           c.blockHits,
		BlockMisses:         c.blockMisses,
		EvictedKVBlocks:     c.evictedKV,
		GDNHits:             c.gdnHits,
		GDNMisses:           c.gdnMisses,
		EvictedGDNSnapshots: c.evictedGDN,
	}
}

// PutBlock inserts or refreshes a 16-token tenant-isolated KV block in the LRU pool.
func (c *SharedPrefixKVCache) PutBlock(tenantID, modelID string, prevBlockKey [32]byte, tokenBlock16 [PrefixBlockTokens]uint32, kvBF16 []byte, commitments [PrefixBlockTokens][48]byte) ([32]byte, error) {
	if tenantID == "" || modelID == "" {
		return [32]byte{}, fmt.Errorf("kvmirror: tenantID and modelID are required for tenant isolation")
	}
	if uint64(len(kvBF16)) != c.kvBytesPerBlock {
		return [32]byte{}, fmt.Errorf("%w: block kv got %d want %d", ErrInvalidKVTokenBytes, len(kvBF16), c.kvBytesPerBlock)
	}
	key := c.BlockKey(tenantID, modelID, prevBlockKey, tokenBlock16)
	entryBytes := uint64(len(kvBF16)) + PrefixBlockTokens*BLS12381RowCommitmentBytes
	if entryBytes > c.maxBytes {
		return [32]byte{}, ErrSharedPrefixCacheOversize
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, ok := c.blocks[key]; ok {
		c.blockLRU.MoveToFront(existing.lruElem)
		return key, nil
	}

	if err := c.evictToFitBytesLocked(entryBytes); err != nil {
		return [32]byte{}, err
	}

	kvCopy := make([]byte, len(kvBF16))
	copy(kvCopy, kvBF16)
	blk := &cachedPrefixBlock{
		key:         key,
		tokens:      tokenBlock16,
		kvBF16:      kvCopy,
		commitments: commitments,
		byteSize:    entryBytes,
	}
	blk.lruElem = c.blockLRU.PushFront(blk)
	c.blocks[key] = blk
	c.usedBytes += entryBytes
	return key, nil
}

// LookupBlock probes a tenant-isolated 16-token KV block, optionally pinning it against
// concurrent LRU eviction until ReleaseBlockPin(blockKey) is called.
func (c *SharedPrefixKVCache) LookupBlock(tenantID, modelID string, prevBlockKey [32]byte, tokenBlock16 [PrefixBlockTokens]uint32, pin bool) (PrefixKVBlock, bool) {
	key := c.BlockKey(tenantID, modelID, prevBlockKey, tokenBlock16)

	c.mu.Lock()
	defer c.mu.Unlock()

	blk, ok := c.blocks[key]
	if !ok {
		c.blockMisses++
		return PrefixKVBlock{}, false
	}
	c.blockHits++
	c.blockLRU.MoveToFront(blk.lruElem)
	if pin {
		blk.pinCount++
	}
	kvCopy := make([]byte, len(blk.kvBF16))
	copy(kvCopy, blk.kvBF16)
	return PrefixKVBlock{
		BlockKey:    blk.key,
		Tokens:      blk.tokens,
		KVBF16:      kvCopy,
		Commitments: blk.commitments,
	}, true
}

// ReleaseBlockPin decrements the active read pin on a cached prefix KV block.
func (c *SharedPrefixKVCache) ReleaseBlockPin(blockKey [32]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if blk, ok := c.blocks[blockKey]; ok && blk.pinCount > 0 {
		blk.pinCount--
	}
}

// PutGDNSnapshot caches a 512-token aligned hot GatedDeltaNet + causal_conv1d state snapshot,
// enforcing the <= 64 snapshot cap via ref-count-aware LRU eviction.
func (c *SharedPrefixKVCache) PutGDNSnapshot(tenantID, modelID string, prefixEndBlockKey [32]byte, tokenCount uint32, capsule segmentring.BoundaryCapsule, pinOnInsert bool) ([32]byte, error) {
	if tenantID == "" || modelID == "" {
		return [32]byte{}, fmt.Errorf("kvmirror: tenantID and modelID are required for GDN snapshot isolation")
	}
	key, err := c.GDNSnapshotKey(tenantID, modelID, prefixEndBlockKey, tokenCount)
	if err != nil {
		return [32]byte{}, err
	}
	deepCap := capsule.DeepClone()
	snapBytes := deepCap.ByteSize()
	if snapBytes == 0 {
		snapBytes = 64 // minimal metadata footprint for zero-state snapshot
	}
	if snapBytes > c.maxBytes {
		deepCap.Zeroize()
		return [32]byte{}, ErrSharedPrefixCacheOversize
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, ok := c.gdnSnaps[key]; ok {
		deepCap.Zeroize()
		c.gdnLRU.MoveToFront(existing.lruElem)
		if pinOnInsert {
			existing.refCount++
		}
		return key, nil
	}

	// Enforce maximum 64 hot GDN snapshots cap (evict unpinned LRU GDN snapshots first).
	for len(c.gdnSnaps) >= c.maxGDNSnapshots {
		if !c.evictOneUnpinnedGDNLocked() {
			deepCap.Zeroize()
			return [32]byte{}, ErrAllGDNSnapshotsPinned
		}
	}

	// Enforce total 24 GiB SharedPrefixKVCache byte budget.
	if err := c.evictToFitBytesLocked(snapBytes); err != nil {
		deepCap.Zeroize()
		return [32]byte{}, err
	}

	initRef := 0
	if pinOnInsert {
		initRef = 1
	}
	entry := &cachedGDNSnapshot{
		key:        key,
		tokenCount: tokenCount,
		capsule:    deepCap,
		byteSize:   snapBytes,
		refCount:   initRef,
	}
	entry.lruElem = c.gdnLRU.PushFront(entry)
	c.gdnSnaps[key] = entry
	c.usedBytes += snapBytes
	return key, nil
}

// AcquireGDNSnapshot looks up a 512-token tenant-isolated GDN hot snapshot, increments its
// reference count so it cannot be evicted while in use, and returns a deep-copied capsule.
// Caller must call ReleaseGDNSnapshot(snapshotKey) when finished.
func (c *SharedPrefixKVCache) AcquireGDNSnapshot(tenantID, modelID string, prefixEndBlockKey [32]byte, tokenCount uint32) (GDNHotSnapshot, bool) {
	key, err := c.GDNSnapshotKey(tenantID, modelID, prefixEndBlockKey, tokenCount)
	if err != nil {
		return GDNHotSnapshot{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	snap, ok := c.gdnSnaps[key]
	if !ok {
		c.gdnMisses++
		return GDNHotSnapshot{}, false
	}
	c.gdnHits++
	snap.refCount++
	c.gdnLRU.MoveToFront(snap.lruElem)
	return GDNHotSnapshot{
		SnapshotKey: snap.key,
		TokenCount:  snap.tokenCount,
		Capsule:     snap.capsule.DeepClone(),
	}, true
}

// ReleaseGDNSnapshot decrements the active reference count on a hot GDN snapshot.
func (c *SharedPrefixKVCache) ReleaseGDNSnapshot(snapshotKey [32]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if snap, ok := c.gdnSnaps[snapshotKey]; ok && snap.refCount > 0 {
		snap.refCount--
	}
}

func (c *SharedPrefixKVCache) evictOneUnpinnedKVBlockLocked() bool {
	for elem := c.blockLRU.Back(); elem != nil; elem = elem.Prev() {
		blk := elem.Value.(*cachedPrefixBlock)
		if blk.pinCount > 0 {
			continue
		}
		c.blockLRU.Remove(elem)
		delete(c.blocks, blk.key)
		segmentring.Zeroize(blk.kvBF16)
		blk.kvBF16 = nil
		for i := range blk.commitments {
			segmentring.Zeroize(blk.commitments[i][:])
		}
		if c.usedBytes >= blk.byteSize {
			c.usedBytes -= blk.byteSize
		} else {
			c.usedBytes = 0
		}
		c.evictedKV++
		return true
	}
	return false
}

func (c *SharedPrefixKVCache) evictOneUnpinnedGDNLocked() bool {
	for elem := c.gdnLRU.Back(); elem != nil; elem = elem.Prev() {
		snap := elem.Value.(*cachedGDNSnapshot)
		if snap.refCount > 0 {
			continue
		}
		c.gdnLRU.Remove(elem)
		delete(c.gdnSnaps, snap.key)
		snap.capsule.Zeroize()
		if c.usedBytes >= snap.byteSize {
			c.usedBytes -= snap.byteSize
		} else {
			c.usedBytes = 0
		}
		c.evictedGDN++
		return true
	}
	return false
}

func (c *SharedPrefixKVCache) evictToFitBytesLocked(needBytes uint64) error {
	for c.usedBytes+needBytes > c.maxBytes {
		if c.evictOneUnpinnedKVBlockLocked() {
			continue
		}
		if c.evictOneUnpinnedGDNLocked() {
			continue
		}
		return ErrAllPrefixEntriesPinned
	}
	return nil
}

// DualHostKVMirror bundles the physically isolated InFlightKVRing (default 32 GiB,
// non-evictable) and SharedPrefixKVCache (default 24 GiB, tenant-isolated LRU + 64 GDN snapshots).
type DualHostKVMirror struct {
	InFlight     *InFlightKVRing
	SharedPrefix *SharedPrefixKVCache
}

// NewDualHostKVMirror constructs both physically isolated host memory pools.
func NewDualHostKVMirror(inFlightCfg InFlightKVRingConfig, sharedCfg SharedPrefixKVCacheConfig) (*DualHostKVMirror, error) {
	inFlight, err := NewInFlightKVRing(inFlightCfg)
	if err != nil {
		return nil, err
	}
	shared, err := NewSharedPrefixKVCache(sharedCfg)
	if err != nil {
		return nil, err
	}
	return &DualHostKVMirror{
		InFlight:     inFlight,
		SharedPrefix: shared,
	}, nil
}

// Close deterministically zeroizes all cached 16-token KV blocks and 512-token GDN hot snapshots.
func (c *SharedPrefixKVCache) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, blk := range c.blocks {
		segmentring.Zeroize(blk.kvBF16)
		blk.kvBF16 = nil
		for i := range blk.commitments {
			segmentring.Zeroize(blk.commitments[i][:])
		}
		delete(c.blocks, k)
	}
	for k, snap := range c.gdnSnaps {
		snap.capsule.Zeroize()
		delete(c.gdnSnaps, k)
	}
	c.blockLRU.Init()
	c.gdnLRU.Init()
	c.usedBytes = 0
	return nil
}

// Close deterministically zeroizes both InFlightKVRing and SharedPrefixKVCache on daemon shutdown.
func (m *DualHostKVMirror) Close() error {
	if m == nil {
		return nil
	}
	var firstErr error
	if m.InFlight != nil {
		if err := m.InFlight.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if m.SharedPrefix != nil {
		if err := m.SharedPrefix.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
