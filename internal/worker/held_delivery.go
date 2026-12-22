package worker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/TrueOpen/cortex/internal/codec"
)

// ErrHeldDeliveryGone is returned by an attempt that runs without a model slot
// (Config.RequireHeldDelivery) and finds no held delivery for its task: it
// must not call the step checker, so it stops and the next attempt takes a
// model slot.
var ErrHeldDeliveryGone = errors.New("the held delivery of this task is gone; the next attempt takes a model slot")

// ErrReleasedDeliveryUnreadable stops an attempt of a task released by an
// earlier process whose file could not be read back for now (the step
// checker's store not reachable yet, a 5xx, a timeout). The release note is
// kept, so the next attempt again runs without a model slot.
var ErrReleasedDeliveryUnreadable = errors.New("the released delivery's file cannot be read back yet; the next attempt tries again without a model slot")

// ErrCommittedFileGone is what a DiffusionFileReader wraps when the step
// checker's store definitively has no file for the task: the release note is
// removed and the next attempt takes a model slot.
var ErrCommittedFileGone = errors.New("the step checker's store has no committed file for the task")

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
// task finishes on its slot, as before.
//
// The deliveries themselves stay in memory. With a directory
// (OpenHeldDeliveries), a delivery whose task was released from its slot
// (MarkReleased) also leaves a small release note there: every field of the
// delivery but the file, with the file's SHA-256 and size. A restart then
// still knows the task needs no model: its re-entries run without a slot and
// read the file back from the step checker's store (DiffusionFileReader),
// checked against the note (Restore), instead of queueing behind the order
// that took the slot. Without a directory nothing survives a restart and the
// task asks the step checker again, on a slot.
type HeldDeliveries struct {
	maxBytes uint64
	dir      string

	mu       sync.Mutex
	bytes    uint64
	entries  map[string]heldDelivery
	released map[string]releaseNote
}

type heldDelivery struct {
	ticket   codec.Hash
	delivery DiffusionDelivery
	size     uint64
}

// NewHeldDeliveries holds up to maxBytes of deliveries; 0 holds none. It
// keeps no release notes.
func NewHeldDeliveries(maxBytes uint64) *HeldDeliveries {
	return &HeldDeliveries{maxBytes: maxBytes, entries: map[string]heldDelivery{}, released: map[string]releaseNote{}}
}

// OpenHeldDeliveries is NewHeldDeliveries keeping its release notes in dir
// (created 0700 if missing), and it reads the notes an earlier process left
// there. A note it cannot read is removed: its task asks the step checker
// again, on a slot.
func OpenHeldDeliveries(maxBytes uint64, dir string) (*HeldDeliveries, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("held deliveries: the release note directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("held deliveries: %w", err)
	}
	h := NewHeldDeliveries(maxBytes)
	h.dir = dir
	names, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("held deliveries: %w", err)
	}
	for _, entry := range names {
		name := entry.Name()
		taskID, isNote := strings.CutSuffix(name, releaseNoteSuffix)
		if entry.IsDir() {
			continue
		}
		var note releaseNote
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if !isNote || err != nil || json.Unmarshal(raw, &note) != nil || note.TaskID != taskID || !validReleaseNoteTaskID(taskID) {
			_ = os.Remove(filepath.Join(dir, name)) // a temporary file, or a note torn by a crash
			continue
		}
		if _, err := note.ticketHash(); err != nil {
			_ = os.Remove(filepath.Join(dir, name))
			continue
		}
		h.released[taskID] = note
	}
	return h, nil
}

func heldDeliverySize(d DiffusionDelivery) uint64 {
	return uint64(len(d.File)) + uint64(len(d.FilePath))*32 + uint64(len(d.MediaType)) + heldDeliveryOverhead
}

// Hold keeps a copy of delivery for the task's dispatch ticket and reports
// whether it is held. An earlier delivery of the task under another ticket is
// dropped first, with its release note. A delivery that does not fit in what is left of the bound is
// not held.
func (h *HeldDeliveries) Hold(taskID string, ticket codec.Hash, delivery DiffusionDelivery) bool {
	if h == nil || taskID == "" {
		return false
	}
	size := heldDeliverySize(delivery)
	h.mu.Lock()
	defer h.mu.Unlock()
	if note, ok := h.released[taskID]; ok && note.Ticket != ticket.String() {
		h.unmarkLocked(taskID)
	}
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

// Drop forgets the task's delivery and its release note, whatever its ticket.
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
	h.unmarkLocked(taskID)
}

// Retain drops every delivery and release note keep refuses and reports how
// many tasks it dropped. The runner calls it with its live infer
// responsibilities, so a delivery whose task left by a path that did not drop
// it does not stay, nor does a note an earlier process left for a task that
// is gone.
func (h *HeldDeliveries) Retain(keep func(taskID string, ticket codec.Hash) bool) int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	dropped := map[string]bool{}
	for taskID, e := range h.entries {
		if keep(taskID, e.ticket) {
			continue
		}
		h.bytes -= e.size
		delete(h.entries, taskID)
		dropped[taskID] = true
	}
	for taskID, note := range h.released {
		if ticket, err := note.ticketHash(); err == nil && keep(taskID, ticket) {
			continue
		}
		h.unmarkLocked(taskID)
		dropped[taskID] = true
	}
	return len(dropped)
}

// releaseNoteSuffix names a release note file: <task id>.released.json.
const releaseNoteSuffix = ".released.json"

// releaseNote is a released task's delivery without its file: what a restart
// needs to finish the task from the file the step checker keeps.
type releaseNote struct {
	TaskID                  string   `json:"task_id"`
	Ticket                  string   `json:"ticket"`
	MediaType               string   `json:"media_type"`
	AnchorRoot              string   `json:"anchor_root"`
	FilePath                []string `json:"file_path"`
	OpeningHash             string   `json:"opening_hash"`
	OpeningSizeBytes        uint64   `json:"opening_size_bytes"`
	MeasuredAudioDurationMS uint64   `json:"measured_audio_duration_ms"`
	FileSHA256              string   `json:"file_sha256"`
	FileBytes               uint64   `json:"file_bytes"`
}

func newReleaseNote(taskID string, ticket codec.Hash, d DiffusionDelivery) releaseNote {
	sum := sha256.Sum256(d.File)
	path := make([]string, 0, len(d.FilePath))
	for _, sibling := range d.FilePath {
		path = append(path, hex.EncodeToString(sibling[:]))
	}
	return releaseNote{TaskID: taskID, Ticket: ticket.String(), MediaType: d.MediaType,
		AnchorRoot: hex.EncodeToString(d.AnchorRoot[:]), FilePath: path,
		OpeningHash: hex.EncodeToString(d.OpeningHash[:]), OpeningSizeBytes: d.OpeningSizeBytes,
		MeasuredAudioDurationMS: d.MeasuredAudioDurationMS,
		FileSHA256:              hex.EncodeToString(sum[:]), FileBytes: uint64(len(d.File))}
}

func (n releaseNote) ticketHash() (codec.Hash, error) { return decodeNoteHash(n.Ticket) }

func decodeNoteHash(text string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != len(out) {
		return out, fmt.Errorf("release note: %q is not 32 hex bytes", text)
	}
	copy(out[:], raw)
	return out, nil
}

// delivery rebuilds the delivery the note was taken from, with file, which
// must be the file the note names.
func (n releaseNote) delivery(file []byte) (DiffusionDelivery, error) {
	sum := sha256.Sum256(file)
	if uint64(len(file)) != n.FileBytes || hex.EncodeToString(sum[:]) != n.FileSHA256 {
		return DiffusionDelivery{}, fmt.Errorf("the file read back (%d bytes, %x) is not the one released (%d bytes, %s)",
			len(file), sum, n.FileBytes, n.FileSHA256)
	}
	d := DiffusionDelivery{File: file, MediaType: n.MediaType, OpeningSizeBytes: n.OpeningSizeBytes,
		MeasuredAudioDurationMS: n.MeasuredAudioDurationMS}
	var err error
	if d.AnchorRoot, err = decodeNoteHash(n.AnchorRoot); err != nil {
		return DiffusionDelivery{}, err
	}
	if d.OpeningHash, err = decodeNoteHash(n.OpeningHash); err != nil {
		return DiffusionDelivery{}, err
	}
	for _, sibling := range n.FilePath {
		node, err := decodeNoteHash(sibling)
		if err != nil {
			return DiffusionDelivery{}, err
		}
		d.FilePath = append(d.FilePath, node)
	}
	return d, nil
}

// validReleaseNoteTaskID keeps a task ID usable as a file name: lowercase hex.
func validReleaseNoteTaskID(taskID string) bool {
	if taskID == "" || len(taskID) > 128 {
		return false
	}
	for _, c := range taskID {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (h *HeldDeliveries) notePath(taskID string) string {
	return filepath.Join(h.dir, taskID+releaseNoteSuffix)
}

// MarkReleased writes the release note of the delivery held for the task under
// ticket: its task was released from its model slot, and a restart must still
// find that the rest of it needs no model. Call it before the slot is given
// back. Without a directory it does nothing. A task whose note is already
// written under ticket is not written again.
//
// The note and its directory are synced, so a power loss does not drop a note
// that was reported written.
func (h *HeldDeliveries) MarkReleased(taskID string, ticket codec.Hash) error {
	if h == nil || h.dir == "" {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if note, ok := h.released[taskID]; ok && note.Ticket == ticket.String() {
		return nil
	}
	e, ok := h.entries[taskID]
	if !ok || e.ticket != ticket {
		return errors.New("held deliveries: no delivery is held for the task under this ticket")
	}
	if !validReleaseNoteTaskID(taskID) {
		return fmt.Errorf("held deliveries: task ID %q is not lowercase hex", taskID)
	}
	note := newReleaseNote(taskID, ticket, e.delivery)
	raw, err := json.Marshal(note)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(h.dir, "."+taskID+".*.tmp")
	if err != nil {
		return fmt.Errorf("held deliveries: %w", err)
	}
	_, werr := tmp.Write(raw)
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), h.notePath(taskID))
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("held deliveries: write the release note: %w", werr)
	}
	if err := syncDir(h.dir); err != nil {
		// Not durable: the task keeps its slot (the caller does not release it).
		_ = os.Remove(h.notePath(taskID))
		return fmt.Errorf("held deliveries: sync the release note directory: %w", err)
	}
	h.released[taskID] = note
	return nil
}

// syncDir makes a rename in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// UnmarkReleased removes the task's release note under ticket, if any: its
// task was not released after all.
func (h *HeldDeliveries) UnmarkReleased(taskID string, ticket codec.Hash) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if note, ok := h.released[taskID]; ok && note.Ticket == ticket.String() {
		h.unmarkLocked(taskID)
	}
}

func (h *HeldDeliveries) unmarkLocked(taskID string) {
	if _, ok := h.released[taskID]; !ok {
		return
	}
	delete(h.released, taskID)
	// A note that cannot be removed is read again at the next start and
	// dropped there by the runner's sweep (Retain) once its task is gone.
	_ = os.Remove(h.notePath(taskID))
}

// Released reports whether the task under ticket has a release note: it was
// released from its slot, in this process or an earlier one.
func (h *HeldDeliveries) Released(taskID string, ticket codec.Hash) bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	note, ok := h.released[taskID]
	return ok && note.Ticket == ticket.String()
}

// Restore rebuilds the delivery of a released task from its release note and
// file, the file read back from the step checker's store, and holds it again.
// A file that is not the one released is refused and the note removed: the
// next attempt takes a slot.
func (h *HeldDeliveries) Restore(taskID string, ticket codec.Hash, file []byte) (DiffusionDelivery, error) {
	if h == nil {
		return DiffusionDelivery{}, ErrHeldDeliveryGone
	}
	h.mu.Lock()
	note, ok := h.released[taskID]
	h.mu.Unlock()
	if !ok || note.Ticket != ticket.String() {
		return DiffusionDelivery{}, ErrHeldDeliveryGone
	}
	delivery, err := note.delivery(file)
	if err != nil {
		h.UnmarkReleased(taskID, ticket)
		return DiffusionDelivery{}, err
	}
	// Held again if it fits; a delivery that does not fit is restored on each
	// attempt instead.
	h.Hold(taskID, ticket, delivery)
	return delivery, nil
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
