package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/store/layout"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"github.com/TrueOpen/wire/dispatch"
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
	// Holds reports whether a task holds a reservation. It is true as well
	// while there is no key directory to hold room in.
	Holds(taskID layout.StoredHash) bool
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

// Holds implements MaterialRoom.
func (r *AuditMaterialRoom) Holds(taskID layout.StoredHash) bool {
	if r == nil {
		return true
	}
	keys := r.keys.Load()
	return keys == nil || keys.HasReservation([32]byte(taskID))
}

// materialRoomCheckEvery spaces the passes over the reservations held, and
// materialRoomCheckBatch bounds the tasks one sweep looks at (sweepMaterialRoom).
const (
	materialRoomCheckEvery = time.Minute
	materialRoomCheckBatch = 32
)

// releaseMaterialRoom gives back the room held for taskID's audit material
// once no ticket of the task can come to need it. It is called wherever a
// ticket's responsibility ends and decides from the stored records alone, so
// calling it early, twice, or for a task another ticket still works is
// harmless. endedHere is set when the task's inference ended on this node
// without a signed receipt. A failure is logged, never returned: giving room
// back must not hold up an answer, and sweepMaterialRoom tries again. Until
// then the reservation is bounded by its expiry height as before.
//
// signed reports that the room stays because the task has a signed receipt,
// which no later change of its records undoes.
func (d *Dispatcher) releaseMaterialRoom(ctx context.Context, taskID layout.StoredHash, endedHere bool) (signed bool) {
	if !d.cfg.AuditMaterial || d.cfg.MaterialRoom == nil || taskID.IsZero() {
		return false
	}
	released, signed, err := d.releaseUnneededRoom(ctx, taskID, endedHere)
	if err != nil {
		d.cfg.Logger.Warn("audit material room not given back; the sweep tries again", "task", taskID.String(), "err", err)
		return false
	}
	if released {
		// The room may have been what stopped this node taking orders.
		d.cfg.Handraise.Notify()
	}
	return signed
}

func (d *Dispatcher) releaseUnneededRoom(ctx context.Context, taskID layout.StoredHash, endedHere bool) (released, signed bool, err error) {
	// Decided and released in one step against HandleOffer's Reserve and the
	// signing of a receipt (StoreReceipt). An offer's record and its task
	// index entry are stored first, then its lease is taken, then the room is
	// reserved, so a reservation made for a new ticket is always seen here
	// together with that ticket.
	d.roomMu.Lock()
	defer d.roomMu.Unlock()
	recs, err := layout.DispatchRecordsForTask(ctx, d.cfg.Store, taskID)
	if err != nil {
		return false, false, fmt.Errorf("records for task: %w", err)
	}
	if len(recs) == 0 {
		return false, false, nil // nothing known about the task: its expiry decides
	}
	for _, rec := range recs {
		if len(rec.Receipt) > 0 {
			return false, true, nil
		}
	}
	for _, rec := range recs {
		if needs, err := d.mayNeedMaterial(ctx, rec, endedHere); err != nil || needs {
			return false, false, err
		}
	}
	released, err = d.cfg.MaterialRoom.Release(taskID)
	return released, false, err
}

// mayNeedMaterial reports whether rec's ticket can still lead to a sampled
// receipt of this node. A signed receipt always can, whatever became of the
// ticket since: its draw may come until the reservation's expiry height.
// Without one, only a ticket that may still sign can, and a receipt is stored
// for a recorded ticket only.
func (d *Dispatcher) mayNeedMaterial(ctx context.Context, rec layout.DispatchRecord, endedHere bool) (bool, error) {
	if len(rec.Receipt) > 0 {
		return true, nil
	}
	switch rec.State {
	case layout.DispatchOffered:
		// Being answered while it holds its lease; without one it was dropped.
		return layout.HasWorkerLease(ctx, d.cfg.Store, rec.TicketHash)
	case layout.DispatchAccepted, layout.DispatchPendingClaim:
		// Accepted, whether or not the accept was sent or the chain has the
		// record, or paused by a notice the chain may contradict.
		failed, err := d.inferFailedHere(ctx, rec)
		return !failed, err
	case layout.DispatchRecorded:
		// The chain records one ticket per order, so this is the ticket the
		// task ended for.
		if endedHere {
			return false, nil
		}
		failed, err := d.inferFailedHere(ctx, rec)
		return !failed, err
	case layout.DispatchRejected, layout.DispatchAcceptUnsent, layout.DispatchRevoked, layout.DispatchSuperseded, layout.DispatchConflict,
		layout.DispatchClaimable, layout.DispatchClaimPending, layout.DispatchClaimPaid, layout.DispatchClaimDismissed, layout.DispatchNotClaimable:
		// Its responsibility is over and it never signs.
		return false, nil
	}
	return true, nil // a state this function does not know keeps its room
}

// StoreReceipt runs store, which puts the signed receipt on ticket's record,
// with room held for the task's material. A receipt leaves this node only
// after it is stored, and a stored receipt keeps the room, so no order that
// can be sampled is without room. The room is normally there since the accept.
// It is not when the reservation went back and the inference signed after all
// (an operator requeued a failed inference, or the failure and the signature
// crossed), when it expired, or when the order was accepted before the plane
// was on. Then it is reserved again here; without room the receipt is not
// stored, so nothing of it is sent, and the attempt is retried like any other
// failure of the receipt step until the infer deadline.
func (d *Dispatcher) StoreReceipt(ctx context.Context, ticket layout.StoredHash, store func() error) error {
	if !d.cfg.AuditMaterial || d.cfg.MaterialRoom == nil {
		return store()
	}
	d.roomMu.RLock()
	defer d.roomMu.RUnlock()
	rec, err := layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
	if err != nil {
		return fmt.Errorf("dispatch record %s: %w", ticket, err)
	}
	// A receipt already stored is repeated on every attempt; its room may
	// have become material since.
	if len(rec.Receipt) == 0 && !d.cfg.MaterialRoom.Holds(rec.TaskID) {
		if err := d.reserveForReceipt(rec); err != nil {
			return fmt.Errorf("no room for the audit material of task %s; its receipt is not signed off: %w", rec.TaskID, err)
		}
		d.cfg.Logger.Info("audit material room reserved again before the receipt", "task", rec.TaskID.String(), "ticket", ticket.String())
	}
	return store()
}

func (d *Dispatcher) reserveForReceipt(rec layout.DispatchRecord) error {
	so := &taskv1.SignedOrderV2{}
	if err := proto.Unmarshal(rec.SignedOrder, so); err != nil {
		return fmt.Errorf("stored order: %w", err)
	}
	order := so.GetOrder()
	// The envelope cap for a file and for a text order without max_tokens; a
	// text order is narrowed to its receipt's token count when its task ends.
	tokens := order.GetGenerationParams().GetMaxOutputTokens()
	bytes := auditMaterialReservation(rec.InputSizeBytes, tokens, tokens == 0 || !dispatch.InlineInputTaskType(uint32(order.GetTaskType())))
	// The receipt lands by the infer deadline and is drawn within the grace.
	expires := max(order.GetOrderExpireHeight(), rec.InferDeadlineHeight) + d.cfg.MaterialReservationGraceBlocks
	return d.cfg.MaterialRoom.Reserve(rec.TaskID, bytes, expires)
}

// sweepMaterialRoom releases reservations no ticket needs any more. A pass
// starts on the first sweep that finds the key directory open and every
// materialRoomCheckEvery after, and looks at materialRoomCheckBatch tasks a
// sweep, so the work lock is never held for long. A task found with a signed
// receipt keeps its room until it is sampled or expires and is not looked at
// again. The passes cover what the release at each exit cannot: a stop between
// a ticket's end and its release, a release that failed, and reservations an
// earlier build left behind (they are kept across restarts). The caller holds
// the work lock.
func (d *Dispatcher) sweepMaterialRoom(ctx context.Context, now time.Time) {
	if !d.cfg.AuditMaterial || d.cfg.MaterialRoom == nil {
		return
	}
	if len(d.roomQueue) == 0 && (d.roomCheckedAt.IsZero() || now.Sub(d.roomCheckedAt) >= materialRoomCheckEvery) {
		held := d.cfg.MaterialRoom.Reserved()
		if len(held) == 0 {
			d.roomSigned = nil
			return // none, or the key directory is not open yet
		}
		d.roomCheckedAt = now
		signed := map[layout.StoredHash]bool{}
		for _, taskID := range held {
			if d.roomSigned[taskID] {
				signed[taskID] = true
				continue
			}
			d.roomQueue = append(d.roomQueue, taskID)
		}
		d.roomSigned = signed
	}
	for range min(len(d.roomQueue), materialRoomCheckBatch) {
		if ctx.Err() != nil {
			return
		}
		taskID := d.roomQueue[0]
		d.roomQueue = d.roomQueue[1:]
		if d.releaseMaterialRoom(ctx, taskID, false) {
			d.roomSigned[taskID] = true
		}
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
