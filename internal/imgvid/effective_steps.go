package imgvid

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"math"
)

const (
	// DefaultP1MaxSteps is the registered scheduler step ceiling for P1 SDXL / Illustrious-XL 2.0.
	DefaultP1MaxSteps uint64 = 50
	// DefaultP1StrengthMilli is the default img2img denoising strength (0.75 = 750 milli) when omitted.
	DefaultP1StrengthMilli uint64 = 750
	// DefaultP1RefMaxDim is the default maximum width/height for flexible P1 reference images ("image-10mb").
	DefaultP1RefMaxDim uint32 = 2048
	// DefaultP1RefMaxBytes is the 10 MiB raw reference image byte ceiling for P1 ("image-10mb").
	DefaultP1RefMaxBytes int = 10 << 20

	// ReasonEffectiveStepsTooFew refuses orders whose derived effective_denoise_steps S < 2 (E-3).
	ReasonEffectiveStepsTooFew = "effective_steps_too_few"
	// ReasonStrengthRange refuses an img2img strength_milli outside (0, 1000] (D-10).
	ReasonStrengthRange = "strength_range"
	// ReasonStrengthForbidden refuses strength_milli on txt2img (len(reference_images) == 0) (D-10).
	ReasonStrengthForbidden = "strength_milli_requires_reference_image"
	// ReasonMaskNotSupported refuses mask / multi-reference inpainting orders on P1 (D-10).
	ReasonMaskNotSupported = "mask_not_supported"
)

// EnsureMinDenoiseSteps is the exact IEEE-754 binary64 Go port of
// llm-multimodal-worker pipelines.base.ensure_min_denoise_steps(steps, strength, max_steps) (E-3).
func EnsureMinDenoiseSteps(steps uint64, strength float64, maxSteps uint64) (uint64, float64, error) {
	if steps < 1 {
		return 0, 0, errors.New("steps must be >= 1")
	}
	if maxSteps < 1 {
		return 0, 0, errors.New("max_steps must be >= 1")
	}
	if math.IsNaN(strength) || math.IsInf(strength, 0) || !(strength > 0.0 && strength <= 1.0) {
		return 0, 0, errors.New("strength must be finite and in (0.0, 1.0]")
	}

	effectiveSteps := steps
	effectiveStrength := strength
	if uint64(float64(effectiveSteps)*effectiveStrength) >= 1 {
		return effectiveSteps, effectiveStrength, nil
	}

	stepCap := effectiveSteps
	if maxSteps > stepCap {
		stepCap = maxSteps
	}
	if uint64(float64(stepCap)*effectiveStrength) >= 1 {
		minSteps := uint64(math.Ceil(1.0 / effectiveStrength))
		clamped := minSteps
		if clamped > stepCap {
			clamped = stepCap
		}
		if clamped > effectiveSteps {
			effectiveSteps = clamped
		}
		if uint64(float64(effectiveSteps)*effectiveStrength) < 1 && effectiveSteps < stepCap {
			effectiveSteps++
		}
	} else {
		effectiveSteps = stepCap
	}

	for uint64(float64(effectiveSteps)*effectiveStrength) < 1 && effectiveStrength < 1.0 {
		candidate := math.Nextafter(1.0/float64(effectiveSteps), math.Inf(1))
		if candidate <= effectiveStrength {
			candidate = math.Nextafter(effectiveStrength, math.Inf(1))
		}
		if candidate > 1.0 {
			candidate = 1.0
		}
		effectiveStrength = candidate
	}
	return effectiveSteps, effectiveStrength, nil
}

// EffectiveDenoiseSteps derives (effective_scheduler_steps, effective_denoise_steps)
// for a diffusion request using the exact IEEE-754 float64 ensure_min_denoise_steps +
// Diffusers get_timesteps rule (E-3).
//
//   - For txt2img (len(reference_images) == 0) or entries without img2img strength
//     truncation (e.g. token-conditioned FLUX imgvid-ref-v1), both values equal request.Steps.
//   - For img2img with strength (Request.StrengthMilli, Entry.StrengthMilli, Entry.Strength,
//     or OrderInputSpec.AllowStrengthMilli / DefaultStrengthMilli), it runs EnsureMinDenoiseSteps
//     and init_timestep = min(int(eff_steps * eff_strength), eff_steps), returning
//     (eff_steps, eff_steps - t_start).
func EffectiveDenoiseSteps(entry Entry, request Request) (effSchedSteps uint64, effDenoiseSteps uint64, err error) {
	if entry.IsSpeech() || request.Speech != nil || request.Transcribe != nil {
		return 0, 0, errors.New("EffectiveDenoiseSteps applies to image/video diffusion requests only")
	}
	if request.Steps == 0 {
		return 0, 0, errors.New("request steps must be >= 1")
	}
	if request.Frames != nil || len(request.ReferenceImages) == 0 {
		return request.Steps, request.Steps, nil
	}

	strength, usesStrength, err := resolveImg2ImgStrength(entry, request)
	if err != nil {
		return 0, 0, err
	}
	if !usesStrength {
		return request.Steps, request.Steps, nil
	}

	maxSteps := entry.MaxSteps
	if maxSteps == 0 {
		maxSteps = DefaultP1MaxSteps
	}
	effSteps, effStrength, err := EnsureMinDenoiseSteps(request.Steps, strength, maxSteps)
	if err != nil {
		return 0, 0, err
	}
	initTimestep := uint64(float64(effSteps) * effStrength)
	if initTimestep > effSteps {
		initTimestep = effSteps
	}
	tStart := effSteps - initTimestep
	return effSteps, effSteps - tStart, nil
}

func resolveImg2ImgStrength(entry Entry, request Request) (float64, bool, error) {
	if request.StrengthMilli > 0 {
		if request.StrengthMilli > 1000 {
			return 0, false, fmt.Errorf("strength_milli %d out of (0, 1000]", request.StrengthMilli)
		}
		return float64(request.StrengthMilli) / 1000.0, true, nil
	}
	if entry.StrengthMilli > 0 {
		if entry.StrengthMilli > 1000 {
			return 0, false, fmt.Errorf("entry strength_milli %d out of (0, 1000]", entry.StrengthMilli)
		}
		return float64(entry.StrengthMilli) / 1000.0, true, nil
	}
	if entry.Strength != nil && *entry.Strength > 0 {
		return *entry.Strength, true, nil
	}
	if entry.OrderInput != nil {
		if entry.OrderInput.DefaultStrengthMilli > 0 {
			if entry.OrderInput.DefaultStrengthMilli > 1000 {
				return 0, false, fmt.Errorf("order_input default_strength_milli %d out of (0, 1000]", entry.OrderInput.DefaultStrengthMilli)
			}
			return float64(entry.OrderInput.DefaultStrengthMilli) / 1000.0, true, nil
		}
		if entry.OrderInput.AllowStrengthMilli {
			return float64(DefaultP1StrengthMilli) / 1000.0, true, nil
		}
	}
	return 0, false, nil
}

// CheckReferenceImage10MB validates a P1 flexible reference image ("image-10mb"):
// non-empty, at most maxBytes (default 10 MiB), decodable PNG, JPEG, or WebP header
// with dimensions in [1..maxWidth] x [1..maxHeight] (default 2048x2048).
func CheckReferenceImage10MB(b []byte, maxWidth, maxHeight uint32, maxBytes int) error {
	if maxBytes <= 0 {
		maxBytes = DefaultP1RefMaxBytes
	}
	if maxWidth == 0 {
		maxWidth = DefaultP1RefMaxDim
	}
	if maxHeight == 0 {
		maxHeight = DefaultP1RefMaxDim
	}
	if len(b) == 0 || len(b) > maxBytes {
		return fmt.Errorf("reference image size %d out of bounds (1..%d)", len(b), maxBytes)
	}
	w, h, err := decodeRefImageDimensions(b)
	if err != nil {
		return err
	}
	if w == 0 || h == 0 || w > maxWidth || h > maxHeight {
		return fmt.Errorf("reference image dimensions %dx%d out of bounds (1..%d x 1..%d)", w, h, maxWidth, maxHeight)
	}
	return nil
}

func decodeRefImageDimensions(b []byte) (uint32, uint32, error) {
	// Support RIFF/WEBP (VP8, VP8L, VP8X) without third-party dependencies, plus stdlib PNG and JPEG.
	if len(b) >= 30 && bytes.Equal(b[0:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")) {
		chunk := string(b[12:16])
		switch chunk {
		case "VP8 ":
			if b[23] != 0x9d || b[24] != 0x01 || b[25] != 0x2a {
				return 0, 0, errors.New("malformed WebP VP8 frame tag")
			}
			w := uint32(binary.LittleEndian.Uint16(b[26:28]) & 0x3fff)
			h := uint32(binary.LittleEndian.Uint16(b[28:30]) & 0x3fff)
			return w, h, nil
		case "VP8L":
			if b[20] != 0x2f {
				return 0, 0, errors.New("malformed WebP VP8L signature")
			}
			bits := binary.LittleEndian.Uint32(b[21:25])
			w := (bits & 0x3fff) + 1
			h := ((bits >> 14) & 0x3fff) + 1
			return w, h, nil
		case "VP8X":
			w := (uint32(b[24]) | uint32(b[25])<<8 | uint32(b[26])<<16) + 1
			h := (uint32(b[27]) | uint32(b[28])<<8 | uint32(b[29])<<16) + 1
			return w, h, nil
		default:
			return 0, 0, errors.New("unsupported WebP chunk")
		}
	}
	cfg, fmtName, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return 0, 0, fmt.Errorf("decode reference image: %w", err)
	}
	if fmtName != "png" && fmtName != "jpeg" {
		return 0, 0, fmt.Errorf("unsupported reference image format %q", fmtName)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return 0, 0, errors.New("invalid reference image dimensions")
	}
	return uint32(cfg.Width), uint32(cfg.Height), nil
}
