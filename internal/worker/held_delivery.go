package worker

import (
	"errors"
	"sync"

	"github.com/TrueOpen/cortex/internal/codec"
)

// ErrHeldDeliveryGone is returned by an attempt that runs without a model slot
// (Config.RequireHeldDelivery) and finds no held delivery for its task: it
// must not call the step checker, so it stops and the next attempt takes a
// model slot.
var ErrHeldDeliveryGone = errors.New("the held delivery of this task is gone; the next attempt takes a model slot")

// heldDeliveryOverhead is what one held delivery costs beside its file and
// audit path: the map entry, the struct and the slice headers, rounded up.
const heldDeliveryOverhead = 512

// HeldDeliveries keeps in memory the delivery of each diffusion task that has
// been generated, so that the rest of the task (the wait for its dispatch
// record, the receipt, the uploads to the Task Builders) re-enters without
// asking the step checker again. The step checker answers a committed request
// from its store, but through the same service that runs the next order's
// generation, so a re-entry could queue behind it; a held delivery needs
// neither the service nor the GPU. That is what lets the runner finish such a
// task without a model slot (daemon: release the slot at delivery).
//
// It is bounded in bytes. A delivery that does not fit is not held and its
// task finishes on its slot, as before. Nothing here survives a restart: the
// task then asks the step checker again, on a slot.
type HeldDeliveries struct {
	maxBytes uint64

	mu      sync.Mutex
	bytes   uint64
	entries map[string]heldDelivery
}

type heldDelivery struct {
	ticket   codec.Hash
	delivery DiffusionDelivery
	size     uint64
}

// NewHeldDeliveries holds up to maxBytes of deliveries; 0 holds none.
func NewHeldDeliveries(maxBytes uint64) *HeldDeliveries {
	return &HeldDeliveries{maxBytes: maxBytes, entries: map[string]heldDelivery{}}
}

func heldDeliverySize(d DiffusionDelivery) uint64 {
	return uint64(len(d.File)) + uint64(len(d.FilePath))*32 + uint64(len(d.MediaType)) + heldDeliveryOverhead
}

// Hold keeps a copy of delivery for the task's dispatch ticket and reports
// whether it is held. An earlier delivery of the task under another ticket is
// dropped first. A delivery that does not fit in what is left of the bound is
// not held.
func (h *HeldDeliveries) Hold(taskID string, ticket codec.Hash, delivery DiffusionDelivery) bool {
	if h == nil || taskID == "" {
		return false
	}
	size := heldDeliverySize(delivery)
	h.mu.Lock()
	defer h.mu.Unlock()
	if old, ok := h.entries[taskID]; ok {
		if old.ticket == ticket {
			return true
		}
		h.bytes -= old.size
		delete(h.entries, taskID)
	}
	if size > h.maxBytes || h.bytes > h.maxBytes-size {
		return false
	}
	held := delivery
	held.File = append([]byte(nil), delivery.File...)
	held.FilePath = append([][32]byte(nil), delivery.FilePath...)
	h.entries[taskID] = heldDelivery{ticket: ticket, delivery: held, size: size}
	h.bytes += size
	return true
}

// Load returns the delivery held for the task under ticket. The caller must
// not modify the returned slices.
func (h *HeldDeliveries) Load(taskID string, ticket codec.Hash) (DiffusionDelivery, bool) {
	if h == nil {
		return DiffusionDelivery{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.entries[taskID]
	if !ok || e.ticket != ticket {
		return DiffusionDelivery{}, false
	}
	return e.delivery, true
}

// Holds reports whether a delivery is held for the task under ticket.
func (h *HeldDeliveries) Holds(taskID string, ticket codec.Hash) bool {
	_, ok := h.Load(taskID, ticket)
	return ok
}

// Drop forgets the task's delivery, whatever its ticket.
func (h *HeldDeliveries) Drop(taskID string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if e, ok := h.entries[taskID]; ok {
		h.bytes -= e.size
		delete(h.entries, taskID)
	}
}

// Retain drops every delivery keep refuses and reports how many it dropped.
// The runner calls it with its live infer responsibilities, so a delivery
// whose task left by a path that did not drop it does not stay.
func (h *HeldDeliveries) Retain(keep func(taskID string, ticket codec.Hash) bool) int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	dropped := 0
	for taskID, e := range h.entries {
		if keep(taskID, e.ticket) {
			continue
		}
		h.bytes -= e.size
		delete(h.entries, taskID)
		dropped++
	}
	return dropped
}

// Usage is the number of held deliveries, their bytes and the bound.
func (h *HeldDeliveries) Usage() (count int, bytes, maxBytes uint64) {
	if h == nil {
		return 0, 0, 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.entries), h.bytes, h.maxBytes
}
