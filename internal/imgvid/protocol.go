// Package imgvid holds the IVC protocol primitives of the diffusion step sampling audit, as fixed by wire's
// docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md (TrueOpen/wire#69) and implemented by the step checker
// (TrueOpen/imgvid-check, `ivc`). Nothing here runs a model or talks to the checker.
package imgvid

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// BeaconSize is the length of a sample beacon: the contract (§5) concatenates its 32 raw bytes, with no length
// prefix, so any other length derives a sample the rest of the network will not reproduce.
const BeaconSize = 32

// RequestIDSize is the length of a checker request ID: the 64 lowercase hex characters of the task ID, without the
// 0x prefix (§4.3). It is hashed as ASCII, so an 0x prefix or an uppercase digit derives a different sample.
const RequestIDSize = 64

// Outcome is the panel verdict an IVC verdict attributes to (§7). UNAVAILABLE is the vote for the Worker's own
// material, so it times the Worker out and must stay apart from an abstention, which counts toward no side.
type Outcome uint8

const (
	Passed Outcome = iota + 1
	WorkerFailed
	OpeningUnavailable
	NoConsensus
	VerifierFailed
)

func (o Outcome) String() string {
	switch o {
	case Passed:
		return "PASS"
	case WorkerFailed:
		return "REJECT"
	case OpeningUnavailable:
		return "UNAVAILABLE"
	case NoConsensus:
		return "NO_VERDICT"
	case VerifierFailed:
		return "VERIFIER_FAIL"
	}
	return fmt.Sprintf("Outcome(%d)", uint8(o))
}

// ErrEnvMismatch reports the start-up vote `ivc verify` prints, and exits 2 on, before it takes any task, when the
// local environment does not match the registry. It is not a per-task verdict: the node cannot check this model and
// must not raise its hand for its tasks.
var ErrEnvMismatch = errors.New("IVC environment does not match the registry")

// DerivePositions returns the two raw values the chain records for a selected task (§5):
//
//	h = SHA-256("IVC-SAMPLE-1" || sample_beacon || request_id), positions = [u64_be(h[0:8]), u64_be(h[8:16])]
//
// They are recorded in this order, neither sorted nor required to differ, and are not reduced: the chain does not
// know the spec's step count.
func DerivePositions(beaconHex, requestID string) ([2]uint64, error) {
	var positions [2]uint64
	beacon, err := hex.DecodeString(beaconHex)
	if err != nil {
		return positions, fmt.Errorf("decode IVC sample beacon: %w", err)
	}
	if len(beacon) != BeaconSize {
		return positions, fmt.Errorf("IVC sample beacon is %d bytes, want %d", len(beacon), BeaconSize)
	}
	if !isLowerHex(requestID) || len(requestID) != RequestIDSize {
		return positions, fmt.Errorf("IVC request ID must be %d lowercase hex characters without 0x", RequestIDSize)
	}
	hasher := sha256.New()
	hasher.Write([]byte("IVC-SAMPLE-1"))
	hasher.Write(beacon)
	hasher.Write([]byte(requestID))
	digest := hasher.Sum(nil)
	return [2]uint64{binary.BigEndian.Uint64(digest[:8]), binary.BigEndian.Uint64(digest[8:16])}, nil
}

// SampleFromRaw maps the chain's two recorded values to the sampled steps with the spec's step count (§5):
//
//	half = floor(S / 2), sampled_steps = [positions[0] mod half, half + positions[1] mod (S - half)]
//
// The two steps always differ, one in each half of the run.
func SampleFromRaw(positions [2]uint64, steps uint64) ([2]uint64, error) {
	var sample [2]uint64
	if steps < 2 {
		return sample, fmt.Errorf("IVC sampling requires at least two steps, got %d", steps)
	}
	half := steps / 2
	sample[0] = positions[0] % half
	sample[1] = half + positions[1]%(steps-half)
	return sample, nil
}

// DeriveSample is the two halves of §5 end to end, for a party that holds the beacon rather than the chain's
// recorded values. It shares SampleFromRaw with the chain path so the two cannot drift.
func DeriveSample(beaconHex, requestID string, steps uint64) ([2]uint64, error) {
	positions, err := DerivePositions(beaconHex, requestID)
	if err != nil {
		return [2]uint64{}, err
	}
	return SampleFromRaw(positions, steps)
}

// FaceStepSampleDomain is the hash domain separating per-face sub-step derivation
// in two-stage FaceDetailer image models (M14, M15) from main-stage step sampling.
const FaceStepSampleDomain = "TRUEOPEN_V1_FACE_STEP_SAMPLE_V1"

// FaceStepPositions derives the two raw uint64 values for one refined face
// (imageIdx, faceIdx) from the task's drawn positions [p0, p1] and 32-byte taskID:
//
//	d = SHA-256("TRUEOPEN_V1_FACE_STEP_SAMPLE_V1" || u64_be(p0) || u64_be(p1) || task_id_32 || u32_be(image_idx) || u32_be(face_idx))
//	positions = [u64_be(d[0:8]), u64_be(d[8:16])]
func FaceStepPositions(positions [2]uint64, taskID [32]byte, imageIdx, faceIdx uint32) [2]uint64 {
	h := sha256.New()
	h.Write([]byte(FaceStepSampleDomain))
	var posBuf [16]byte
	binary.BigEndian.PutUint64(posBuf[0:8], positions[0])
	binary.BigEndian.PutUint64(posBuf[8:16], positions[1])
	h.Write(posBuf[:])
	h.Write(taskID[:])
	var idxBuf [8]byte
	binary.BigEndian.PutUint32(idxBuf[0:4], imageIdx)
	binary.BigEndian.PutUint32(idxBuf[4:8], faceIdx)
	h.Write(idxBuf[:])
	sum := h.Sum(nil)
	return [2]uint64{
		binary.BigEndian.Uint64(sum[0:8]),
		binary.BigEndian.Uint64(sum[8:16]),
	}
}

// SampleFaceSteps maps FaceStepPositions onto [0 .. faceEffectiveSteps-1] via
// SampleFromRaw (returning []uint64{0} when faceEffectiveSteps == 1).
func SampleFaceSteps(positions [2]uint64, taskID [32]byte, imageIdx, faceIdx uint32, faceEffectiveSteps uint64) ([]uint64, error) {
	if faceEffectiveSteps == 0 {
		return nil, errors.New("face_effective_steps must be positive")
	}
	raw := FaceStepPositions(positions, taskID, imageIdx, faceIdx)
	if faceEffectiveSteps == 1 {
		return []uint64{0}, nil
	}
	sampled, err := SampleFromRaw(raw, faceEffectiveSteps)
	if err != nil {
		return nil, err
	}
	return []uint64{sampled[0], sampled[1]}, nil
}

// ClassifyVerdict maps a vote and kind of `ivc verify` to the panel verdict it reveals as (§7). A PASS carries a
// null kind in the checker's output, which decodes to the empty string.
func ClassifyVerdict(vote, kind string) (Outcome, error) {
	switch vote {
	case "PASS":
		if kind == "" {
			return Passed, nil
		}
	case "FAIL":
		switch kind {
		case "opening", "structure", "steps", "frames", "file", "audio", "codes",
			"mel", "tokens", "encoder_anchor", "margin_anchor",
			"denoise", "vae_chunk", "mp4_container", "yuv_psnr":
			// "audio" and "codes" are a speech TTS checker's; "mel", "tokens",
			// "encoder_anchor" and "margin_anchor" are SPEECH_TRANSCRIBE_V1 ASR's;
			// "denoise", "vae_chunk", "mp4_container" and "yuv_psnr" are ivc4's.
			return WorkerFailed, nil
		}
	case "ABSTAIN":
		if kind == "opening_unavailable" {
			// The storage checked the opening's hash when the Worker uploaded it, so an opening the Verifier
			// cannot obtain, or whose bytes differ from the receipt, is the Worker's own material: UNAVAILABLE,
			// never a REJECT and never the Verifier's own failure.
			return OpeningUnavailable, nil
		}
		if _, err := AbstainReason(kind); err == nil {
			return NoConsensus, nil
		}
	case "VERIFIER_FAIL":
		switch kind {
		case "verifier":
			return VerifierFailed, nil
		case "env_mismatch":
			return 0, ErrEnvMismatch
		}
	}
	return 0, fmt.Errorf("unsupported IVC verdict vote=%q kind=%q", vote, kind)
}

// AbstainReason is the ProofVerdictResultV1 reason a NO_VERDICT reveal carries for an abstaining kind (§7). Only an
// abstention has one; every other verdict leaves the field unset.
func AbstainReason(kind string) (string, error) {
	switch kind {
	case "encoding_env":
		return "ENCODING_ENV", nil
	case "gateway_file":
		return "GATEWAY_FILE", nil
	case "request_not_registered":
		return "REQUEST_INVALID", nil
	}
	return "", fmt.Errorf("IVC kind %q is not an abstention", kind)
}

func isLowerHex(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return !('0' <= r && r <= '9' || 'a' <= r && r <= 'f')
	}) < 0
}
