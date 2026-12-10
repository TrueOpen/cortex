package openingda

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
)

const (
	DomainOpeningPushAuthV1      = "TRUEOPEN_OPENING_PUSH_AUTH_V1"
	DomainOpeningRelayPullAuthV1 = "TRUEOPEN_OPENING_RELAY_PULL_V1"

	envelopeWireMagic   uint32 = 0x544F4B43 // "TOKC"
	envelopeWireVersion uint32 = 1

	DefaultRelayChunkBytes = 1 << 20 // 1 MiB ranged relay pull chunks
)

var (
	ErrInsufficientPanelQuorum = errors.New("openingda: failed to collect >= 2/3 staked panel custody votes")
	ErrUnauthorizedRelayPeer   = errors.New("openingda: peer public key is not an authorized H+2 party")
	ErrEnvelopeTampered        = errors.New("openingda: envelope digest or ciphertext sha256 mismatch")
)

// SampledOpeningJob describes a segment selected at height H+2 for 5-party KC_tag distribution.
type SampledOpeningJob struct {
	ChainID       string
	TaskID        [32]byte
	SegmentDigest [32]byte
	// FivePartyPubs holds compressed 33-byte secp256k1 registered keys in canonical order:
	// [0]=P1 (Primary Prover), [1]=P2 (Backup Prover), [2]=V1, [3]=V2, [4]=V3.
	FivePartyPubs [dispatch.FivePartyCount][]byte
	OpeningBlob   []byte
	// Optional deterministic CEK override for test vectors; nil generates fresh CSPRNG 32B CEK.
	DeterministicCEK *[32]byte
}

// PanelPushTarget abstracts pushing an encrypted envelope to one staked Panel Verifier V_{0..2}.
type PanelPushTarget interface {
	PushToPanelVerifier(ctx context.Context, verifierIdx uint8, chainID string, taskID [32]byte, env dispatch.KeyCommittingOpeningEnvelope) (dispatch.PanelCustodyVote, error)
}

// ProverPushTarget abstracts pushing an encrypted envelope to Primary (P1) or Backup (P2) Prover.
type ProverPushTarget interface {
	PushToProver(ctx context.Context, isBackup bool, chainID string, taskID [32]byte, env dispatch.KeyCommittingOpeningEnvelope) (dispatch.ProverCustodyAck, error)
}

// DistributionResult captures the sealed envelope, >=2/3 staked Panel OpeningDAReceipt,
// and any immediate ProverCustodyAcks collected during concurrent push.
type DistributionResult struct {
	Envelope      dispatch.KeyCommittingOpeningEnvelope
	DAReceipt     dispatch.OpeningDAReceipt
	PrimaryAck    *dispatch.ProverCustodyAck
	BackupAck     *dispatch.ProverCustodyAck
	ProverPushErr [2]error
}

// SealSampledSegmentOpening encrypts OpeningBlob once under a fresh 32-byte CEK via
// dispatch.SealKeyCommittingOpening, producing KC_tag and deterministic HPKE wraps for
// {P1, P2, V1, V2, V3}, and immediately zeroizes CEK from memory.
func SealSampledSegmentOpening(job SampledOpeningJob) (dispatch.KeyCommittingOpeningEnvelope, error) {
	if job.ChainID == "" {
		return dispatch.KeyCommittingOpeningEnvelope{}, fmt.Errorf("openingda: chainID is required")
	}
	var cek [32]byte
	if job.DeterministicCEK != nil {
		cek = *job.DeterministicCEK
	} else {
		if _, err := rand.Read(cek[:]); err != nil {
			return dispatch.KeyCommittingOpeningEnvelope{}, fmt.Errorf("openingda: csprng cek: %w", err)
		}
	}
	defer segmentring.Zeroize(cek[:])

	return dispatch.SealKeyCommittingOpening(cek, job.SegmentDigest, job.FivePartyPubs, job.OpeningBlob)
}

// ExtractPanelPubKeys slices {V1, V2, V3} public keys out of canonical FivePartyPubs.
func ExtractPanelPubKeys(fivePartyPubs [dispatch.FivePartyCount][]byte) [3][]byte {
	return [3][]byte{
		fivePartyPubs[dispatch.PartyIndexVerifier1],
		fivePartyPubs[dispatch.PartyIndexVerifier2],
		fivePartyPubs[dispatch.PartyIndexVerifier3],
	}
}

// DistributeSampledOpening seals the opening with KC_tag, fans out concurrently to
// {V1, V2, V3} and {P1, P2}, discharges Worker timeout liability immediately as soon as
// >= 2/3 valid staked Panel signatures form an OpeningDAReceipt, and collects available
// ProverCustodyAcks.
func DistributeSampledOpening(
	ctx context.Context,
	job SampledOpeningJob,
	panelTarget PanelPushTarget,
	proverTarget ProverPushTarget,
	onWorkerLiabilityDischarged func(dispatch.OpeningDAReceipt),
) (DistributionResult, error) {
	var res DistributionResult
	if panelTarget == nil {
		return res, fmt.Errorf("openingda: panelTarget is required")
	}
	env, err := SealSampledSegmentOpening(job)
	if err != nil {
		return res, err
	}
	res.Envelope = env
	panelPubs := ExtractPanelPubKeys(job.FivePartyPubs)

	baseReceipt := dispatch.OpeningDAReceipt{
		ChainID:          job.ChainID,
		TaskID:           job.TaskID,
		SegmentDigest:    job.SegmentDigest,
		CiphertextSHA256: env.CiphertextSHA256,
		KCTag:            env.KCTag,
	}
	expectedReceiptDigest := baseReceipt.Digest()

	// Kick off concurrent {P1, P2} Prover pushes in parallel with {V1, V2, V3} Panel pushes.
	var proverWG sync.WaitGroup
	var proverMu sync.Mutex
	if proverTarget != nil {
		for pIdx := 0; pIdx < 2; pIdx++ {
			isBackup := pIdx == 1
			proverPub := job.FivePartyPubs[pIdx]
			proverWG.Add(1)
			go func(idx int, backup bool, pub []byte) {
				defer proverWG.Done()
				ack, pErr := proverTarget.PushToProver(ctx, backup, job.ChainID, job.TaskID, env)
				if pErr == nil {
					pErr = ValidateProverCustodyAck(ack, job.ChainID, job.TaskID, env, backup, pub)
				}
				proverMu.Lock()
				defer proverMu.Unlock()
				if pErr != nil {
					res.ProverPushErr[idx] = pErr
					return
				}
				ackCopy := ack
				if backup {
					res.BackupAck = &ackCopy
				} else {
					res.PrimaryAck = &ackCopy
				}
			}(pIdx, isBackup, proverPub)
		}
	}

	type panelOutcome struct {
		vote dispatch.PanelCustodyVote
		err  error
	}
	voteCh := make(chan panelOutcome, 3)
	panelCtx, cancelPanel := context.WithCancel(ctx)
	defer cancelPanel()

	for v := uint8(0); v < 3; v++ {
		go func(vIdx uint8) {
			vote, vErr := panelTarget.PushToPanelVerifier(panelCtx, vIdx, job.ChainID, job.TaskID, env)
			if vErr == nil {
				if vote.VerifierIndex != vIdx {
					vErr = fmt.Errorf("panel verifier %d returned mismatched index %d", vIdx, vote.VerifierIndex)
				} else if sigErr := dispatch.VerifyDigestSignature(panelPubs[vIdx], expectedReceiptDigest[:], vote.Signature); sigErr != nil {
					vErr = fmt.Errorf("panel verifier %d bad signature: %w", vIdx, sigErr)
				}
			}
			voteCh <- panelOutcome{vote: vote, err: vErr}
		}(v)
	}

	var validVotes []dispatch.PanelCustodyVote
	var panelErrs []error
	discharged := false

	for received := 0; received < 3; received++ {
		out := <-voteCh
		if out.err != nil {
			panelErrs = append(panelErrs, out.err)
		} else {
			validVotes = append(validVotes, out.vote)
		}
		// Immediately discharge Worker liability once >= 2/3 staked Panel votes arrive!
		if !discharged && len(validVotes) >= 2 {
			candidate := baseReceipt
			candidate.Votes = append([]dispatch.PanelCustodyVote(nil), validVotes...)
			if qErr := candidate.VerifyQuorum(panelPubs); qErr == nil {
				res.DAReceipt = candidate
				discharged = true
				cancelPanel() // Do not block on slow/offline 3rd verifier!
				if onWorkerLiabilityDischarged != nil {
					onWorkerLiabilityDischarged(candidate)
				}
				break
			}
		}
	}

	if !discharged {
		proverWG.Wait()
		return res, fmt.Errorf("%w: got %d valid votes (errors=%v)", ErrInsufficientPanelQuorum, len(validVotes), panelErrs)
	}

	// Drain any already-completed 3rd vote non-blockingly and wait for concurrent Prover pushes.
	select {
	case out := <-voteCh:
		if out.err == nil {
			res.DAReceipt.Votes = append(res.DAReceipt.Votes, out.vote)
		}
	default:
	}
	proverWG.Wait()
	return res, nil
}

// ValidateProverCustodyAck verifies cryptographic signature and exact envelope binding
// on a ProverCustodyAck from P1 or P2.
func ValidateProverCustodyAck(
	ack dispatch.ProverCustodyAck,
	chainID string,
	taskID [32]byte,
	env dispatch.KeyCommittingOpeningEnvelope,
	expectBackup bool,
	proverPubCompressed []byte,
) error {
	if ack.ChainID != chainID || ack.TaskID != taskID || ack.SegmentDigest != env.SegmentDigest {
		return fmt.Errorf("openingda: prover custody ack identity mismatch")
	}
	if ack.CiphertextSHA256 != env.CiphertextSHA256 || ack.KCTag != env.KCTag {
		return fmt.Errorf("openingda: prover custody ack commitment mismatch")
	}
	if ack.IsBackupProver != expectBackup {
		return fmt.Errorf("openingda: prover custody ack backup flag mismatch")
	}
	return ack.Verify(proverPubCompressed)
}

// IsPrimaryProverMissSlashEligible implements ADR-0047 §3.3.1:
// ProverMissSlash against P1 is permitted ONLY when P1 has signed ProverCustodyAck
// OR >= 2/3 staked Panel {V1, V2, V3} have signed OpeningDAReceipt (guaranteeing P1 can
// pull chunks from authenticated relay_peers without unstaked DA withholding!).
func IsPrimaryProverMissSlashEligible(
	chainID string,
	taskID [32]byte,
	env dispatch.KeyCommittingOpeningEnvelope,
	primaryAck *dispatch.ProverCustodyAck,
	daReceipt *dispatch.OpeningDAReceipt,
	primaryPub []byte,
	panelPubs [3][]byte,
) bool {
	if primaryAck != nil {
		if ValidateProverCustodyAck(*primaryAck, chainID, taskID, env, false, primaryPub) == nil {
			return true
		}
	}
	if daReceipt != nil {
		if daReceipt.ChainID == chainID &&
			daReceipt.TaskID == taskID &&
			daReceipt.SegmentDigest == env.SegmentDigest &&
			daReceipt.CiphertextSHA256 == env.CiphertextSHA256 &&
			daReceipt.KCTag == env.KCTag &&
			daReceipt.VerifyQuorum(panelPubs) == nil {
			return true
		}
	}
	return false
}

// MarshalEnvelopeHeader serializes the fixed-size KeyCommittingOpeningEnvelope metadata
// (excluding Ciphertext, which is transferred via ranged relay chunks).
// Fixed size: 4 (magic) + 4 (ver) + 32*3 (digests) + 5*(33+32) (recipients) + 8 (ciphertextLen) = 437 bytes.
func MarshalEnvelopeHeader(env dispatch.KeyCommittingOpeningEnvelope) []byte {
	out := make([]byte, 4+4+96+dispatch.FivePartyCount*65+8)
	binary.BigEndian.PutUint32(out[0:4], envelopeWireMagic)
	binary.BigEndian.PutUint32(out[4:8], envelopeWireVersion)
	copy(out[8:40], env.SegmentDigest[:])
	copy(out[40:72], env.KCTag[:])
	copy(out[72:104], env.CiphertextSHA256[:])
	off := 104
	for i := 0; i < dispatch.FivePartyCount; i++ {
		copy(out[off:off+33], env.Recipients[i].EphemeralPubKey[:])
		copy(out[off+33:off+65], env.Recipients[i].WrappedCEK[:])
		off += 65
	}
	binary.BigEndian.PutUint64(out[off:off+8], uint64(len(env.Ciphertext)))
	return out
}

// UnmarshalEnvelopeHeader decodes the 437-byte envelope metadata and expected ciphertext length.
func UnmarshalEnvelopeHeader(raw []byte) (dispatch.KeyCommittingOpeningEnvelope, uint64, error) {
	var env dispatch.KeyCommittingOpeningEnvelope
	const wantLen = 4 + 4 + 96 + dispatch.FivePartyCount*65 + 8
	if len(raw) != wantLen {
		return env, 0, fmt.Errorf("openingda: expected %d-byte envelope header, got %d", wantLen, len(raw))
	}
	if binary.BigEndian.Uint32(raw[0:4]) != envelopeWireMagic || binary.BigEndian.Uint32(raw[4:8]) != envelopeWireVersion {
		return env, 0, fmt.Errorf("openingda: invalid envelope header magic or version")
	}
	copy(env.SegmentDigest[:], raw[8:40])
	copy(env.KCTag[:], raw[40:72])
	copy(env.CiphertextSHA256[:], raw[72:104])
	off := 104
	for i := 0; i < dispatch.FivePartyCount; i++ {
		copy(env.Recipients[i].EphemeralPubKey[:], raw[off:off+33])
		copy(env.Recipients[i].WrappedCEK[:], raw[off+33:off+65])
		off += 65
	}
	ctLen := binary.BigEndian.Uint64(raw[off : off+8])
	return env, ctLen, nil
}
