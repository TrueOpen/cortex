package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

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
	// Release drops a task's reservation and reports whether it had one.
	// Material already written is not affected.
	Release(taskID layout.StoredHash) (bool, error)
	// Reserved lists the tasks that hold a reservation.
	Reserved() []layout.StoredHash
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

// Release implements MaterialRoom.
func (r *AuditMaterialRoom) Release(taskID layout.StoredHash) (bool, error) {
	if r == nil {
		return false, nil
	}
	keys := r.keys.Load()
	if keys == nil {
		return false, nil
	}
	return keys.Unreserve([32]byte(taskID))
}

// Reserved implements MaterialRoom.
func (r *AuditMaterialRoom) Reserved() []layout.StoredHash {
	if r == nil {
		return nil
	}
	keys := r.keys.Load()
	if keys == nil {
		return nil
	}
	ids := keys.Reserved()
	out := make([]layout.StoredHash, len(ids))
	for i, id := range ids {
		out[i] = layout.StoredHash(id)
	}
	return out
}

// materialRoomCheckEvery spaces the sweep's pass over the reservations held
// (sweepMaterialRoom).
const materialRoomCheckEvery = time.Minute

// releaseMaterialRoom gives back the room held for taskID's audit material
// once no ticket of the task can come to need it. It is called wherever a
// ticket's responsibility ends and decides from the stored records alone, so
// calling it early, twice, or for a task another ticket still works is
// harmless. endedHere is set when the task's inference ended on this node
// without a signed receipt. A failure is logged, never returned: giving room
// back must not hold up an answer, and sweepMaterialRoom tries again. Until
// then the reservation is bounded by its expiry height as before.
func (d *Dispatcher) releaseMaterialRoom(ctx context.Context, taskID layout.StoredHash, endedHere bool) {
	if !d.cfg.AuditMaterial || d.cfg.MaterialRoom == nil || taskID.IsZero() {
		return
	}
	released, err := d.releaseUnneededRoom(ctx, taskID, endedHere)
	if err != nil {
		d.cfg.Logger.Warn("audit material room not given back; the sweep tries again", "task", taskID.String(), "err", err)
		return
	}
	if released {
		// The room may have been what stopped this node taking orders.
		d.cfg.Handraise.Notify()
	}
}

func (d *Dispatcher) releaseUnneededRoom(ctx context.Context, taskID layout.StoredHash, endedHere bool) (bool, error) {
	// Decided and released in one step against HandleOffer's Reserve, which
	// takes the ticket's lease first: a reservation just made is either not
	// there yet or its lease is seen here.
	d.roomMu.Lock()
	defer d.roomMu.Unlock()
	recs, err := layout.DispatchRecordsForTask(ctx, d.cfg.Store, taskID)
	if err != nil {
		return false, fmt.Errorf("records for task: %w", err)
	}
	if len(recs) == 0 {
		return false, nil // nothing known about the task: its expiry decides
	}
	for _, rec := range recs {
		if needs, err := d.mayNeedMaterial(ctx, rec, endedHere); err != nil || needs {
			return false, err
		}
	}
	return d.cfg.MaterialRoom.Release(taskID)
}

// mayNeedMaterial reports whether rec's ticket can still lead to a sampled
// receipt of this node. A signed receipt always can, whatever became of the
// ticket since: its draw may come until the reservation's expiry height.
func (d *Dispatcher) mayNeedMaterial(ctx context.Context, rec layout.DispatchRecord, endedHere bool) (bool, error) {
	if len(rec.Receipt) > 0 {
		return true, nil
	}
	switch {
	case rec.State == layout.DispatchOffered:
		// Being answered while it holds its lease; without one it was dropped.
		return layout.HasWorkerLease(ctx, d.cfg.Store, rec.TicketHash)
	case rec.State == layout.DispatchRecorded && endedHere:
		return false, nil
	case rec.State.HoldsDuty():
		failed, err := d.inferFailedHere(ctx, rec)
		return !failed, err
	}
	return false, nil
}

// sweepMaterialRoom releases reservations no ticket needs any more, on the
// first sweep that finds the key directory open and every
// materialRoomCheckEvery after. It covers what the release at each exit cannot:
// a stop between a ticket's end and its release, a release that failed, and
// reservations an earlier build left behind (they are kept across restarts).
// The caller holds the work lock.
func (d *Dispatcher) sweepMaterialRoom(ctx context.Context, now time.Time) {
	if !d.cfg.AuditMaterial || d.cfg.MaterialRoom == nil {
		return
	}
	if !d.roomCheckedAt.IsZero() && now.Sub(d.roomCheckedAt) < materialRoomCheckEvery {
		return
	}
	held := d.cfg.MaterialRoom.Reserved()
	if len(held) == 0 {
		return // none, or the key directory is not open yet
	}
	d.roomCheckedAt = now
	for _, taskID := range held {
		if ctx.Err() != nil {
			return
		}
		d.releaseMaterialRoom(ctx, taskID, false)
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
