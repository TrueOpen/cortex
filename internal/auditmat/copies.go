package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"

	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Copies of a locked bundle.
//
// The chain records one holding Task Builder. The task's other Task Builders
// copy the material from it, but cannot once it is gone; this Worker still has
// the same envelope in its RAM-only key directory until the audit concludes, so
// some time after the lock it offers it to every selected Task Builder. One
// that already has it (or does not keep copies) says so before anything is
// uploaded. This is best effort: it changes no receipt, rescue or retention,
// and a failure costs the Worker nothing.
const (
	// DefaultOfferCopiesAfter leaves the Task Builders time to copy the
	// material among themselves first.
	DefaultOfferCopiesAfter = 60 * time.Second
	// DefaultOfferCopiesEvery spaces repeated offers of one task (a Task
	// Builder may lose its copy with a restart).
	DefaultOfferCopiesEvery = 10 * time.Minute
	// offerCopiesTimeout bounds one round of offers.
	offerCopiesTimeout = 5 * time.Minute
)

// offerCopies starts a round of offers when one is due, one task at a time and
// in the background so that uploads with a deadline never wait for it.
func (s *Service) offerCopies(ctx context.Context, st *taskState, task TaskRef, m *taskv1.MaterialLockState) Status {
	if m.GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED || s.cfg.OfferCopiesAfter < 0 {
		return StatusIdle
	}
	now := s.cfg.Now()
	if st.offerLock != m.GetLockedHeight() || st.offerNext.IsZero() {
		st.offerLock = m.GetLockedHeight()
		s.setOfferNext(st, now.Add(s.cfg.OfferCopiesAfter))
	}
	if now.Before(st.offerNext) {
		return StatusIdle
	}
	if !s.offerMu.TryLock() {
		return StatusPending
	}
	s.setOfferNext(st, now.Add(DefaultOfferCopiesEvery))
	s.offers.Add(1)
	go func() {
		defer s.offers.Done()
		defer s.offerMu.Unlock()
		octx, cancel := context.WithTimeout(ctx, offerCopiesTimeout)
		defer cancel()
		if err := s.offerRound(octx, task, m); err != nil {
			s.cfg.Log.Info("audit material copies not offered everywhere", "task", fmt.Sprintf("%x", task.TaskID), "error", err)
		}
	}()
	return StatusIdle
}

func (s *Service) setOfferNext(st *taskState, at time.Time) {
	s.mu.Lock()
	st.offerNext = at
	s.mu.Unlock()
}

// NextWork is when an idle task has work again without any chain event (the
// next offer of its copies); zero when it has none.
func (s *Service) NextWork(id [32]byte) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.tasks[id]; st != nil {
		return st.offerNext
	}
	return time.Time{}
}

// offerRound offers the locked envelope to each selected Task Builder.
func (s *Service) offerRound(ctx context.Context, task TaskRef, m *taskv1.MaterialLockState) error {
	if key, _, err := s.lockedMaterial(task.TaskID, m); err != nil {
		// After a restart the envelope may be gone; otherwise a Task Builder
		// attested a bundle this Worker never sent.
		s.cfg.Log.Error("the locked audit material is not one this Worker holds; no copy can be offered",
			"task", fmt.Sprintf("%x", task.TaskID), "locked_bundle", fmt.Sprintf("%x", m.GetBundleHash()), "holder", m.GetHolderBuilder(), "error", err)
		return nil
	} else {
		key.Zero()
	}
	builders, err := s.chain.TaskBuilders(ctx, task.TaskID)
	if err != nil {
		return err
	}
	nonce, err := s.ownNonce(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, builder := range builders {
		if err := s.offerTo(ctx, builder, task, m, nonce); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", builder, err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

// offerTo asks one Task Builder for a ticket for exactly the locked envelope
// and uploads it only when the Task Builder wants it.
func (s *Service) offerTo(ctx context.Context, builder string, task TaskRef, m *taskv1.MaterialLockState, nonce uint64) error {
	client, err := s.builders.AuditMaterialClient(ctx, builder)
	if err != nil {
		return err
	}
	req := &nexusv1.AuditUploadTicketRequestV1{SchemaVersion: 1, ChainId: s.cfg.ChainID, TaskId: task.TaskID[:], WorkerOperatorAddress: s.cfg.WorkerOperator,
		BundleCipherSha256: m.GetBundleHash(), BundleSizeBytes: m.GetSizeBytes(), IsReupload: m.GetReuploadUsed(),
		IssuedUnixMs: uint64(s.cfg.Now().UnixMilli()), ServiceAuthorizationNonce: nonce}
	if err := s.signed(ctx, req, func(b []byte) { req.ServiceSignature = b }); err != nil {
		return err
	}
	ticket, err := client.IssueAuditUploadTicket(ctx, connect.NewRequest(req))
	switch connect.CodeOf(err) {
	case connect.CodeAlreadyExists, connect.CodeFailedPrecondition:
		if err != nil {
			return nil // it has the material, or keeps no copies
		}
	}
	if err != nil {
		return err
	}
	key, envelope, err := s.lockedMaterial(task.TaskID, m)
	if err != nil {
		return err
	}
	defer key.Zero()
	if err := s.put(ctx, ticket.Msg, envelope); err != nil {
		return err
	}
	keyBytes := key.Bytes()
	defer auditmaterial.ZeroBytes(keyBytes)
	confirm := &nexusv1.AuditUploadConfirmRequestV1{SchemaVersion: 1, ChainId: s.cfg.ChainID, TaskId: task.TaskID[:], WorkerOperatorAddress: s.cfg.WorkerOperator,
		UploadNonce: ticket.Msg.GetUploadNonce(), AuditKey: keyBytes, IssuedUnixMs: uint64(s.cfg.Now().UnixMilli()), ServiceAuthorizationNonce: nonce,
		KeyServiceEndpoint: s.cfg.KeyServiceEndpoint, KeyServiceTlsCertSha256: append([]byte(nil), s.cfg.KeyServiceCertSHA256[:]...)}
	if err := s.signed(ctx, confirm, func(b []byte) { confirm.ServiceSignature = b }); err != nil {
		return err
	}
	out, err := client.ConfirmAuditMaterialUpload(ctx, connect.NewRequest(confirm))
	auditmaterial.ZeroBytes(confirm.AuditKey)
	if err != nil {
		return err
	}
	if item := out.Msg.GetFailedCheckItem(); item != 0 {
		return fmt.Errorf("refused the copy (check %d)", item)
	}
	s.cfg.Log.Info("audit material copy uploaded to another Task Builder", "task", fmt.Sprintf("%x", task.TaskID), "builder", builder)
	return nil
}

// lockedMaterial is the retained key and envelope of the bundle the chain
// locked. The caller zeroes the key.
func (s *Service) lockedMaterial(taskID [32]byte, m *taskv1.MaterialLockState) (auditmaterial.Key, []byte, error) {
	for _, phase := range []string{PhaseKey(m.GetReuploadUsed(), m.GetReuploadRequestedHeight()), PhaseKey(false, 0)} {
		fp, key, envelope, ok, err := s.cfg.Keys.PhaseMaterial(s.cfg.ChainID, taskID, phase)
		if err != nil {
			return auditmaterial.Key{}, nil, err
		}
		if !ok {
			continue
		}
		if sum := sha256.Sum256(envelope); bytes.Equal(fp[:], m.GetKeyFingerprint()) && bytes.Equal(sum[:], m.GetBundleHash()) {
			return key, envelope, nil
		}
		key.Zero()
	}
	return auditmaterial.Key{}, nil, errors.New("the locked envelope is no longer retained here")
}
