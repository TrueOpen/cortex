package daemon

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
)

// AuditMaterialOpeningName is the step checker's opening file (the .ivo of
// wire ANCHOR_DIFFUSION_STEP_SAMPLING_V1 section 6) inside the V1 audit
// material bundle of an image, video or speech generation task. The bundle of
// such a task is:
//
//   - input.bin: the order input, whose SHA-256 is the order's input_hash;
//   - output.bin: the delivered file (PNG, MP4 or WAV), whose SHA-256 is the
//     receipt's output_hash (section 4.4);
//   - anchor-opening.ivo: the opening, whose step checker root is the
//     receipt's WORKER_ANCHOR_OPENING commitment and which commits the file
//     hash (section 7, checks 4 to 7).
//
// It is the material a panel member reads today from the Worker and the
// Builders, in one place.
const AuditMaterialOpeningName = "anchor-opening.ivo"

// diffusionAuditMaterialSupported says whether the V1 audit material of an
// entry's tasks can be built from what the Worker keeps. The ADR-0047 (MM7)
// entries are not: their checks need MediaCAS payloads (reference audio,
// voice prompts) or the ivc4 commitment profile, which this bundle does not
// carry. Their models are not registered as V1-audit capable, so the chain
// never dispatches them under V1 and they are never sampled.
func diffusionAuditMaterialSupported(entry imgvid.Entry) error {
	switch {
	case entry.IsIVC4():
		return fmt.Errorf("%w: ivc4 (ADR-0047) entry", auditmat.ErrUnsupportedProfile)
	case entry.IsTranscribe():
		return fmt.Errorf("%w: speech transcription (ADR-0047) entry", auditmat.ErrUnsupportedProfile)
	case profileRequiresMediaCAS(chainclient.CurrentProfileSnapshot{}, entry):
		return fmt.Errorf("%w: entry whose orders read MediaCAS payloads (ADR-0047)", auditmat.ErrUnsupportedProfile)
	}
	return nil
}

// auditMaterialFiles returns the order input, the delivered file and the
// opening of a diffusion task this node recorded, each checked against the
// commitment recorded at generation. found is false when this node holds no
// diffusion record for the task (a text task).
func (d *DiffusionWorker) auditMaterialFiles(ctx context.Context, taskID string) (input, file, opening []byte, found bool, err error) {
	if d == nil {
		return nil, nil, nil, false, nil
	}
	record, err := d.tasks.get(taskID)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, nil, true, err
	}
	entry, err := d.cfg.Registry.Entry(record.Model)
	if err != nil {
		return nil, nil, nil, true, fmt.Errorf("diffusion task %s names entry %q: %w", taskID, record.Model, err)
	}
	if err := diffusionAuditMaterialSupported(entry); err != nil {
		return nil, nil, nil, true, err
	}
	inputHash, err := decodeHash32(record.InputHash)
	if err != nil {
		return nil, nil, nil, true, fmt.Errorf("recorded input hash: %w", err)
	}
	outputHash, err := decodeHash32(record.OutputHash)
	if err != nil {
		return nil, nil, nil, true, fmt.Errorf("recorded output hash: %w", err)
	}
	openingHash, err := decodeHash32(record.OpeningSHA256)
	if err != nil {
		return nil, nil, nil, true, fmt.Errorf("recorded opening hash: %w", err)
	}
	if input, err = d.cfg.Service.Input(ctx, taskID); err != nil {
		return nil, nil, nil, true, fmt.Errorf("order input from the step checker service: %w", err)
	}
	if sha256.Sum256(input) != inputHash {
		return nil, nil, nil, true, errors.New("the step checker service keeps another order input than the recorded one")
	}
	if file, err = d.cfg.Service.File(ctx, taskID); err != nil {
		return nil, nil, nil, true, fmt.Errorf("delivered file from the step checker service: %w", err)
	}
	if sha256.Sum256(file) != outputHash {
		return nil, nil, nil, true, errors.New("the step checker service keeps another file than the delivered one")
	}
	// The opening the anchor audit path already kept, or the service's.
	path := filepath.Join(d.cfg.StateDir, "openings", taskID+".ivo")
	if raw, err := os.ReadFile(path); err == nil && uint64(len(raw)) == record.OpeningBytes && sha256.Sum256(raw) == openingHash {
		opening = raw
	} else {
		if opening, err = d.cfg.Service.Opening(ctx, taskID); err != nil {
			return nil, nil, nil, true, fmt.Errorf("opening from the step checker service: %w", err)
		}
		if uint64(len(opening)) != record.OpeningBytes || sha256.Sum256(opening) != openingHash {
			return nil, nil, nil, true, errors.New("the step checker service serves an opening other than the committed one")
		}
	}
	return input, file, opening, true, nil
}
