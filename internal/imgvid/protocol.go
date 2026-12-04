package imgvid

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"unicode/utf8"
)

// Outcome is the panel verdict an IVC verdict attributes to, matching the verdicts ivc.order.panel_vote reveals.
type Outcome uint8

const (
	Passed Outcome = iota + 1
	WorkerFailed
	// OpeningUnavailable is platform-side: the Verifier could not obtain the opening from the storage, or the
	// bytes differ from the upload-receipt hash. It reveals as UNAVAILABLE with no abstain reason, so it stays
	// separate from the abstentions that carry one.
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

// ErrEnvMismatch reports the start-up vote `ivc verify` prints before it takes any task, when the local environment
// does not match the registry. It is not a per-task verdict: the node is not ready for the model and must not take
// tasks for it.
var ErrEnvMismatch = errors.New("IVC environment does not match the registry")

func DeriveSample(beaconHex, requestID string, steps uint64) ([2]uint64, error) {
	var sample [2]uint64
	if steps < 2 {
		return sample, fmt.Errorf("IVC sampling requires at least two steps")
	}
	if !utf8.ValidString(requestID) || utf8.RuneCountInString(requestID) < 1 || utf8.RuneCountInString(requestID) > 128 {
		return sample, fmt.Errorf("IVC request ID must contain 1..128 Unicode characters")
	}
	beacon, err := hex.DecodeString(beaconHex)
	if err != nil {
		return sample, fmt.Errorf("decode IVC beacon: %w", err)
	}
	hasher := sha256.New()
	hasher.Write([]byte("IVC-SAMPLE-1"))
	hasher.Write(beacon)
	hasher.Write([]byte(requestID))
	digest := hasher.Sum(nil)
	return SampleFromRaw([2]uint64{binary.BigEndian.Uint64(digest[:8]), binary.BigEndian.Uint64(digest[8:16])}, steps)
}

func SampleFromRaw(raw [2]uint64, steps uint64) ([2]uint64, error) {
	var sample [2]uint64
	if steps < 2 {
		return sample, fmt.Errorf("IVC sampling requires at least two steps")
	}
	half := steps / 2
	sample[0] = raw[0] % half
	sample[1] = half + raw[1]%(steps-half)
	return sample, nil
}

func ClassifyVerdict(vote, kind string) (Outcome, error) {
	switch vote {
	case "PASS":
		if kind == "" {
			return Passed, nil
		}
	case "FAIL":
		switch kind {
		case "opening", "structure", "steps", "frames", "file":
			return WorkerFailed, nil
		}
	case "ABSTAIN":
		switch kind {
		case "opening_unavailable":
			return OpeningUnavailable, nil
		case "encoding_env", "gateway_file", "request_not_registered":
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
