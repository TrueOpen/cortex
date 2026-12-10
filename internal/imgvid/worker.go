package imgvid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
)

// The Worker's side of the diffusion audit. It generates through the checker,
// which commits to every denoiser output and to the delivered file in one
// tree, then hands the Builders the file with the audit path of its leaf, and
// keeps the opening until the audit ends.
//
//	order -> Generated: the delivered file, its receipt facts and the audit path
//	      -> the file and the path go to the Builders
//	      -> selected: the opening is served and MsgSubmitAnchorOpening is sent

// Generated is one finished request: what goes to the Builders now, and what
// the Worker must be able to serve if the task is sampled.
type Generated struct {
	RequestID string
	// AnchorRoot is the receipt's evidence commitment: the Merkle root of the
	// denoiser outputs and the delivered file.
	AnchorRoot [32]byte
	// File is the delivered PNG or MP4, uploaded whole. OutputHash is the
	// receipt's output_hash, the SHA-256 of these exact bytes.
	File       []byte
	OutputHash [32]byte
	MediaType  string
	// FilePath is the audit path of the file's leaf, which a Task Builder
	// checks against AnchorRoot before it confirms the upload.
	FilePath [][32]byte
	// OpeningPath, OpeningHash and OpeningSizeBytes describe the opening file
	// the Worker keeps and serves. It is uploaded only if the task is sampled.
	OpeningPath      string
	OpeningHash      [32]byte
	OpeningSizeBytes uint64
}

// MediaTypeFor is the media type a task type's delivered file is uploaded
// with (§4.4).
func MediaTypeFor(taskType TaskType) (string, error) {
	switch taskType {
	case ImageGeneration:
		return "image/png", nil
	case VideoGeneration:
		return "video/mp4", nil
	case SpeechGeneration:
		return MediaTypeWAV, nil
	case SpeechTranscription:
		return MediaTypeJSON, nil
	}
	return "", fmt.Errorf("task type %s has no diffusion media type", taskType)
}

// Generate runs one request through the checker and assembles everything the
// Worker owes for it. The audit path is rebuilt against the committed root
// here rather than trusted: a Task Builder that refuses the path fails the
// whole delivery, and the task then fails as a Worker timeout, so it is far
// better caught before the upload than after it.
func Generate(ctx context.Context, checker *Checker, registry Registry, request Request, taskType TaskType) (Generated, error) {
	entry, err := registry.Entry(request.Model)
	if err != nil {
		return Generated{}, err
	}
	mediaType, err := MediaTypeFor(taskType)
	if err != nil {
		return Generated{}, err
	}
	if err := entry.checkRequestKind(request, taskType); err != nil {
		return Generated{}, err
	}
	commitments, err := checker.Generate(ctx, request.Model, []Request{request})
	if err != nil {
		return Generated{}, err
	}
	commitment := commitments[0]
	if commitment.RequestID != request.RequestID {
		return Generated{}, fmt.Errorf("the checker committed to request %q, not %q", commitment.RequestID, request.RequestID)
	}
	file, err := os.ReadFile(commitment.Delivered)
	if err != nil {
		return Generated{}, fmt.Errorf("read the delivered file: %w", err)
	}
	path, err := checker.FilePath(ctx, commitment, file, entry, request)
	if err != nil {
		return Generated{}, err
	}
	root, err := hash32(commitment.Root)
	if err != nil {
		return Generated{}, fmt.Errorf("committed root: %w", err)
	}
	openingHash, err := hash32(commitment.OpeningSHA256)
	if err != nil {
		return Generated{}, fmt.Errorf("opening hash: %w", err)
	}
	// The opening is the Worker's own material for the whole audit: a member
	// that cannot fetch it, or that fetches other bytes, votes UNAVAILABLE and
	// the Worker is timed out. So its hash and size are checked on disk now,
	// while the request can still be regenerated.
	stat, err := os.Stat(commitment.Opening)
	if err != nil {
		return Generated{}, fmt.Errorf("the opening the Worker must serve is not readable: %w", err)
	}
	if uint64(stat.Size()) != commitment.OpeningBytes {
		return Generated{}, fmt.Errorf("the opening is %d bytes on disk, the checker reported %d", stat.Size(), commitment.OpeningBytes)
	}
	return Generated{
		RequestID: request.RequestID, AnchorRoot: root,
		File: file, OutputHash: sha256.Sum256(file), MediaType: mediaType, FilePath: path,
		OpeningPath: commitment.Opening, OpeningHash: openingHash, OpeningSizeBytes: commitment.OpeningBytes,
	}, nil
}

// Opening is what MsgSubmitAnchorOpening records when the task is sampled
// (§6). There is one submission, and the Worker serves both files itself: a
// Builder never serves them, so a file that cannot be fetched is the
// Worker's.
type Opening struct {
	// Positions are the audit's two recorded values, one by one in recorded
	// order.
	Positions        [2]uint64
	OpeningHash      [32]byte
	OpeningSizeBytes uint64
	// OpeningURI is where the opening file is served, and AnchorCommitURI
	// where the order's input bytes are. Version 3 has no separate anchor
	// material, so the field carries the input's location.
	OpeningURI      string
	AnchorCommitURI string
}

// SubmitOpening assembles the opening submission for a sampled task. The URIs
// are the Worker's own addresses; a frozen da_uri_prefix, when the audit has
// one, is the caller's to apply.
func (g Generated) SubmitOpening(positions [2]uint64, openingURI, anchorCommitURI string) (Opening, error) {
	if openingURI == "" || anchorCommitURI == "" {
		return Opening{}, fmt.Errorf("a sampled task serves both the opening and the order input")
	}
	// The hash and size were taken from the opening the checker wrote; a
	// submission that names others is refused by every member that fetches.
	if g.OpeningSizeBytes == 0 {
		return Opening{}, fmt.Errorf("request %s has no opening to submit", g.RequestID)
	}
	return Opening{
		Positions: positions, OpeningHash: g.OpeningHash, OpeningSizeBytes: g.OpeningSizeBytes,
		OpeningURI: openingURI, AnchorCommitURI: anchorCommitURI,
	}, nil
}

// ServeOpening reads the opening file back and checks it against what was
// submitted, which is what the Worker's own file server does before it hands
// the bytes to a panel member.
func (g Generated) ServeOpening() ([]byte, error) {
	opening, err := os.ReadFile(g.OpeningPath)
	if err != nil {
		return nil, fmt.Errorf("serve the opening of %s: %w", g.RequestID, err)
	}
	if uint64(len(opening)) != g.OpeningSizeBytes || sha256.Sum256(opening) != g.OpeningHash {
		return nil, fmt.Errorf("the opening of %s on disk is not the one recorded on chain", g.RequestID)
	}
	return opening, nil
}

func hash32(text string) ([32]byte, error) {
	var out [32]byte
	if !isLowerHex(text) || len(text) != 64 {
		return out, fmt.Errorf("%q is not 64 lowercase hex characters", text)
	}
	raw, err := hex.DecodeString(text)
	if err != nil {
		return out, err
	}
	copy(out[:], raw)
	return out, nil
}
