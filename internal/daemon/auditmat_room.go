package daemon

import (
	"encoding/hex"
	"encoding/json"
	"sync/atomic"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// MaterialRoom holds room in the V1 audit material key directory for the
// material of accepted orders (C4 code audit round 2 N5): an order is taken
// only when its material, should it be sampled, would fit next to what is
// already held and reserved.
type MaterialRoom interface {
	Reserve(taskID layout.StoredHash, bytes int64, expiresHeight uint64) error
	// Resize sets a reservation to the size of the delivered material; it
	// never refuses (the order is already taken).
	Resize(taskID [32]byte, bytes int64)
}

// Bounds of the room held for one order's material.
const (
	// auditMaterialEnvelopeCap is the largest envelope a Task Builder takes
	// (nexus audit_material.max_bundle_bytes default).
	auditMaterialEnvelopeCap = int64(256 << 20)
	// textMaterialBytesPerToken bounds what one output token adds to a text
	// bundle: the output text and the token and value evidence. Measured on
	// the C4 integration stack (profile required_top_k 20; 16, 256 and 2048
	// tokens): 1090, 959 and 951 bytes per token before compression, the
	// value evidence (top-k ids and logprobs, binary) being almost all of it.
	// Compression is not counted on: the mock engine's constant logprobs
	// packed to 6 bytes per token, real ones do not (C4 code audit round 3 R2).
	textMaterialBytesPerToken = int64(1000)
	// materialFixedBytes covers the container, the evidence manifests and
	// the key, receipt and phase files.
	materialFixedBytes = int64(1 << 20)
	// DefaultMaterialReservationGraceBlocks holds the room past the order's
	// expiry height for the receipt's draw (max_vrf_wait_blocks is 300 in
	// the recommended parameters).
	DefaultMaterialReservationGraceBlocks = uint64(1000)
)

// auditMaterialReservation is the room held for an order at its accept: the
// envelope cap for an image, video or speech order (its file and opening are
// known only once delivered, when Resize narrows it), and for a text order
// its input plus a bound per output token.
func auditMaterialReservation(inputBytes, maxOutputTokens uint64, diffusion bool) int64 {
	if diffusion {
		return auditMaterialEnvelopeCap
	}
	n := materialFixedBytes
	if inputBytes > uint64(auditMaterialEnvelopeCap) || maxOutputTokens > uint64(auditMaterialEnvelopeCap/textMaterialBytesPerToken) {
		return auditMaterialEnvelopeCap
	}
	n += int64(inputBytes) + int64(maxOutputTokens)*textMaterialBytesPerToken
	return min(n, auditMaterialEnvelopeCap)
}

// auditMaterialEnvelopeBound is the envelope size of a delivered diffusion
// task's material (plain = input + file + opening): incompressible content,
// one GCM tag per 4 MiB chunk, and the container.
func auditMaterialEnvelopeBound(plain uint64) int64 {
	if plain >= uint64(auditMaterialEnvelopeCap) {
		return auditMaterialEnvelopeCap
	}
	tags := (plain/(4<<20) + 1) * 16
	return min(int64(plain+tags)+materialFixedBytes, auditMaterialEnvelopeCap)
}

// AuditMaterialRoom is the late-bound MaterialRoom of the audit material
// plane: the dispatch plane is built before the plane opens its key
// directory. Until Bind it holds nothing.
type AuditMaterialRoom struct {
	keys atomic.Pointer[auditmat.KeyStore]
}

// Bind sets the key directory the room is held in.
func (r *AuditMaterialRoom) Bind(keys *auditmat.KeyStore) {
	if r != nil {
		r.keys.Store(keys)
	}
}

// Reserve implements MaterialRoom.
func (r *AuditMaterialRoom) Reserve(taskID layout.StoredHash, bytes int64, expiresHeight uint64) error {
	if r == nil {
		return nil
	}
	keys := r.keys.Load()
	if keys == nil {
		return nil
	}
	return keys.Reserve([32]byte(taskID), bytes, expiresHeight)
}

// Resize implements MaterialRoom.
func (r *AuditMaterialRoom) Resize(taskID [32]byte, bytes int64) {
	if r == nil {
		return
	}
	if keys := r.keys.Load(); keys != nil {
		keys.Resize(taskID, bytes)
	}
}

// narrowMaterialRoom sets the room held for a text task whose receipt is
// signed to the size of its material, from the receipt's generated token
// count instead of the order's max_tokens (C4 code audit round 3 R2). An
// image, video or speech task is narrowed by the diffusion worker at delivery,
// from the sizes of its files.
func (d *Dispatcher) narrowMaterialRoom(taskID layout.StoredHash, recs []layout.DispatchRecord) {
	if !d.cfg.AuditMaterial || d.cfg.MaterialRoom == nil {
		return
	}
	if d.cfg.Diffusion != nil {
		if _, err := d.cfg.Diffusion.tasks.get(hex.EncodeToString(taskID[:])); err == nil {
			return
		}
	}
	for _, rec := range recs {
		var r builderclient.SignedInferReceipt
		if len(rec.Receipt) == 0 || json.Unmarshal(rec.Receipt, &r) != nil {
			continue
		}
		d.cfg.MaterialRoom.Resize([32]byte(taskID), auditMaterialReservation(rec.InputSizeBytes, r.GeneratedTokenCount, false))
		return
	}
}

// holdsV1Material reports whether the audit material plane holds material
// (keys and envelopes) for a task.
func (d *DiffusionWorker) holdsV1Material(taskID string) bool {
	room := d.materialRoom.Load()
	if room == nil {
		return false
	}
	keys := room.keys.Load()
	id, err := decodeHexHash32(taskID)
	return keys != nil && err == nil && keys.Has(id)
}

// setMaterialRoom lets the diffusion worker narrow the room held for a
// delivered task to its material's size.
func (d *DiffusionWorker) setMaterialRoom(room *AuditMaterialRoom) {
	if d != nil {
		d.materialRoom.Store(room)
	}
}
