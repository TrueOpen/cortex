package worker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/kvmirror"
	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
)

const (
	// HeaderStreamAccepted is the <5ms hot-path acknowledgement header sent back to
	// Regional Edge Nexus immediately after PreDispatchTicket verification and InFlightKVRing
	// slot allocation, cancelling Nexus's 150ms fast-failover timer before LLM prefill runs.
	HeaderStreamAccepted        = "X-TrueOpen-Stream-Accepted"
	HeaderStreamAcceptedValue   = "1"
	HeaderAdmissionBrake        = "X-TrueOpen-Admission-Brake"
	HeaderStreamAcceptLatencyUs = "X-TrueOpen-Accept-Latency-Us"

	// StreamAcceptFastAckTarget is the <5ms SLO for writing and flushing X-TrueOpen-Stream-Accepted: 1.
	StreamAcceptFastAckTarget = 5 * time.Millisecond
)

var (
	ErrPreDispatchReplay      = errors.New("worker: duplicate PreDispatchTicket rejected")
	ErrPreDispatchExpired     = errors.New("worker: PreDispatchTicket expired or not yet valid at current height")
	ErrPreDispatchWrongWorker = errors.New("worker: PreDispatchTicket addresses another worker operator")
)

// StreamAcceptRequest bundles an incoming Edge Nexus PreDispatchTicket with current height
// and active ProfileVersion requirements.
type StreamAcceptRequest struct {
	Ticket             dispatch.PreDispatchTicket
	NexusPubCompressed []byte
	CurrentHeight      uint64
	Profile            handraise.ProfileSpec
}

// AcceptedPreDispatchStream represents an admitted stream whose PreDispatchTicket verified,
// whose non-evictable InFlightKVRing window is locked, and whose X-TrueOpen-Stream-Accepted: 1
// header has already been flushed to Edge Nexus.
type AcceptedPreDispatchStream struct {
	StreamID      [32]byte
	Ticket        dispatch.PreDispatchTicket
	AcceptLatency time.Duration
	kvRing        *kvmirror.InFlightKVRing
	once          sync.Once
}

// MarkDone transitions the admitted stream's InFlightKVRing reservation to [DONE],
// immediately reclaiming unused worst-case token slack while keeping generated tokens
// locked until H+2 VRF resolution.
func (s *AcceptedPreDispatchStream) MarkDone() error {
	if s == nil || s.kvRing == nil {
		return nil
	}
	var err error
	s.once.Do(func() {
		err = s.kvRing.MarkStreamDone(s.StreamID)
	})
	return err
}

// AbortBeforeSegments releases the pre-allocated InFlightKVRing window if the stream
// fails or aborts before emitting any committed SubStreamSegment.
func (s *AcceptedPreDispatchStream) AbortBeforeSegments() error {
	if s == nil || s.kvRing == nil {
		return nil
	}
	var err error
	s.once.Do(func() {
		err = s.kvRing.AbortEmptyOrHaltedStream(s.StreamID, false)
	})
	return err
}

// PreDispatchStreamAcceptor validates PreDispatchTickets, enforces ProfileVersion / from_height,
// bf16 KV, env_class_id, SegmentRing 90% AdmissionBrake, and InFlightKVRing non-evictable slot
// allocation, then flushes X-TrueOpen-Stream-Accepted: 1 in < 5ms.
type PreDispatchStreamAcceptor struct {
	ChainID        string
	WorkerOperator string
	SegmentRing    *segmentring.SegmentRingBuffer
	InFlightKV     *kvmirror.InFlightKVRing
	CapabilityGate *handraise.NodeCapabilityGate

	mu          sync.Mutex
	seenTickets map[[32]byte]uint64 // ticketDigest -> expiryHeight
}

// NewPreDispatchStreamAcceptor constructs a hot-path PreDispatchTicket stream acceptor.
func NewPreDispatchStreamAcceptor(
	chainID string,
	workerOperator string,
	segRing *segmentring.SegmentRingBuffer,
	inFlightKV *kvmirror.InFlightKVRing,
	capGate *handraise.NodeCapabilityGate,
) (*PreDispatchStreamAcceptor, error) {
	if chainID == "" || workerOperator == "" || inFlightKV == nil {
		return nil, fmt.Errorf("worker: chainID, workerOperator, and InFlightKVRing are required")
	}
	return &PreDispatchStreamAcceptor{
		ChainID:        chainID,
		WorkerOperator: workerOperator,
		SegmentRing:    segRing,
		InFlightKV:     inFlightKV,
		CapabilityGate: capGate,
		seenTickets:    make(map[[32]byte]uint64),
	}, nil
}

// AcceptAndFlushHeader executes all ticket, capability, brake, and InFlightKVRing checks,
// and immediately writes + flushes `X-TrueOpen-Stream-Accepted: 1` to rw when admitted.
// On any rejection, writes the appropriate HTTP error code (503 on AdmissionBrake so Nexus
// triggers 150ms fast failover, 403/400 on invalid ticket/capability) WITHOUT setting
// X-TrueOpen-Stream-Accepted.
func (a *PreDispatchStreamAcceptor) AcceptAndFlushHeader(
	ctx context.Context,
	rw http.ResponseWriter,
	req StreamAcceptRequest,
) (*AcceptedPreDispatchStream, error) {
	started := time.Now()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// 1. Check SegmentRing 90% watermark brake & InFlightKVRing backpressure immediately.
	if a.SegmentRing != nil {
		if err := a.SegmentRing.CheckNewTicketAdmission(); err != nil {
			writeBrakeRejection(rw, err)
			return nil, err
		}
	}
	if a.InFlightKV.AdmissionBrakeActive() {
		writeBrakeRejection(rw, kvmirror.ErrInFlightKVAdmissionBrake)
		return nil, kvmirror.ErrInFlightKVAdmissionBrake
	}

	// 2. Check ProfileVersion / from_height, bf16 KV precision lock, env_class_id & track gate.
	if a.CapabilityGate != nil {
		if err := a.CapabilityGate.CanWorkerHandraiseOrAccept(req.CurrentHeight, req.Profile); err != nil {
			// A profile whose tokenizer is still loading is refused like a brake: 503, so
			// the Builder fails over at once, and the next ticket is taken once it loads.
			if errors.Is(err, handraise.ErrAdmissionBrakeEngaged) || errors.Is(err, handraise.ErrProfileTokenizerWarming) {
				writeBrakeRejection(rw, err)
			} else if rw != nil {
				http.Error(rw, err.Error(), http.StatusForbidden)
			}
			return nil, err
		}
	}

	// 3. Validate PreDispatchTicket cryptographic signature, operator binding, and height bounds.
	t := req.Ticket
	if t.ChainID != a.ChainID {
		err := fmt.Errorf("worker: PreDispatchTicket chain_id %q != %q", t.ChainID, a.ChainID)
		if rw != nil {
			http.Error(rw, err.Error(), http.StatusForbidden)
		}
		return nil, err
	}
	if t.WorkerOperator != a.WorkerOperator {
		if rw != nil {
			http.Error(rw, ErrPreDispatchWrongWorker.Error(), http.StatusForbidden)
		}
		return nil, ErrPreDispatchWrongWorker
	}
	if req.CurrentHeight < t.IssuedHeight || req.CurrentHeight > t.ExpiryHeight {
		if rw != nil {
			http.Error(rw, ErrPreDispatchExpired.Error(), http.StatusForbidden)
		}
		return nil, ErrPreDispatchExpired
	}
	if t.MaxAuditWorkTokens == 0 {
		err := fmt.Errorf("worker: PreDispatchTicket max_audit_work_tokens must be > 0")
		if rw != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
		}
		return nil, err
	}
	ticketDigest, err := t.Digest()
	if err != nil {
		if rw != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
		}
		return nil, err
	}
	if err := t.Verify(req.NexusPubCompressed); err != nil {
		if rw != nil {
			http.Error(rw, "invalid PreDispatchTicket signature: "+err.Error(), http.StatusForbidden)
		}
		return nil, err
	}

	a.mu.Lock()
	// Prune expired replay entries lazily when table grows.
	if len(a.seenTickets) > 4096 {
		for k, exp := range a.seenTickets {
			if exp < req.CurrentHeight {
				delete(a.seenTickets, k)
			}
		}
	}
	if _, dup := a.seenTickets[ticketDigest]; dup {
		a.mu.Unlock()
		if rw != nil {
			http.Error(rw, ErrPreDispatchReplay.Error(), http.StatusConflict)
		}
		return nil, ErrPreDispatchReplay
	}
	a.seenTickets[ticketDigest] = t.ExpiryHeight
	a.mu.Unlock()

	// 4. Allocate non-evictable worst-case token slot in InFlightKVRing.
	if err := a.InFlightKV.AdmitStream(ticketDigest, t.MaxAuditWorkTokens); err != nil {
		a.mu.Lock()
		delete(a.seenTickets, ticketDigest)
		a.mu.Unlock()
		writeBrakeRejection(rw, err)
		return nil, err
	}

	// 5. Immediately write and flush X-TrueOpen-Stream-Accepted: 1 (< 5ms hot path).
	elapsed := time.Since(started)
	if rw != nil {
		rw.Header().Set(HeaderStreamAccepted, HeaderStreamAcceptedValue)
		rw.Header().Set(HeaderStreamAcceptLatencyUs, strconv.FormatInt(elapsed.Microseconds(), 10))
		rw.WriteHeader(http.StatusOK)
		if flusher, ok := rw.(http.Flusher); ok {
			flusher.Flush()
		}
	}

	return &AcceptedPreDispatchStream{
		StreamID:      ticketDigest,
		Ticket:        t,
		AcceptLatency: time.Since(started),
		kvRing:        a.InFlightKV,
	}, nil
}

func writeBrakeRejection(rw http.ResponseWriter, err error) {
	if rw == nil {
		return
	}
	rw.Header().Set(HeaderAdmissionBrake, "1")
	http.Error(rw, err.Error(), http.StatusServiceUnavailable)
}
