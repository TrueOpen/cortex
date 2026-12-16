package imgvid

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"strconv"
	"unicode/utf8"
)

// Reference images in image orders (wire docs/ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1.md): an entry with an
// order_input block of form imgvid-ref-v1 takes a five-member input, the base input plus reference_images, a list
// of base64 PNGs of one registered size. The request carries the strings unchanged; the checker decodes them.

// RefInputForm is the only order input form besides the base four-member input.
const (
	RefInputForm      = "imgvid-ref-v1"
	RefFormatPNGRGB8  = "png-rgb8"
	RefFormatImage10M = "image-10mb"
)

// OrderInputSpec is an entry's order_input block.
type OrderInputSpec struct {
	Form                    string   `json:"form"`
	GuidanceMilliMin        int64    `json:"guidance_milli_min"`
	GuidanceMilliMax        int64    `json:"guidance_milli_max"`
	NegativePrompt          string   `json:"negative_prompt"`
	AllowNullNegativePrompt bool     `json:"allow_null_negative_prompt,omitempty"`
	AllowStrengthMilli      bool     `json:"allow_strength_milli,omitempty"`
	DefaultStrengthMilli    uint64   `json:"default_strength_milli,omitempty"`
	ReferenceRoles          []string `json:"reference_roles,omitempty"`
	Reference               struct {
		Format   string `json:"format"`
		Width    uint32 `json:"width"`
		Height   uint32 `json:"height"`
		MaxBytes int    `json:"max_bytes"`
	} `json:"reference"`
	// Lora is the lora block of an entry whose orders name LoRA files (wire ANCHOR_DIFFUSION_LORA_V1); nil for
	// the five-member input.
	Lora *LoraSpec `json:"lora"`
}

func (o *OrderInputSpec) isP1Mode() bool {
	if o == nil {
		return false
	}
	return o.AllowNullNegativePrompt || o.AllowStrengthMilli || o.NegativePrompt == "nullable" || o.Reference.Format == RefFormatImage10M
}

func (o *OrderInputSpec) allowsNullNegativePrompt() bool {
	return o != nil && (o.AllowNullNegativePrompt || o.NegativePrompt == "nullable")
}

func (o *OrderInputSpec) validate() error {
	if o.Form != RefInputForm {
		return fmt.Errorf("order_input.form %q is not supported", o.Form)
	}
	if o.GuidanceMilliMin <= 0 || o.GuidanceMilliMax < o.GuidanceMilliMin {
		return errors.New("order_input guidance range is malformed")
	}
	if o.NegativePrompt != "empty" && o.NegativePrompt != "any" && o.NegativePrompt != "nullable" {
		return fmt.Errorf("order_input.negative_prompt %q is not supported", o.NegativePrompt)
	}
	if o.DefaultStrengthMilli > 1000 {
		return fmt.Errorf("order_input.default_strength_milli %d out of (0, 1000]", o.DefaultStrengthMilli)
	}
	if len(o.ReferenceRoles) > 0 {
		if o.isP1Mode() && len(o.ReferenceRoles) > 1 {
			return errors.New("P1 order_input refuses mask reference_roles")
		}
		if len(o.ReferenceRoles) > 2 || o.ReferenceRoles[0] != "image" || (len(o.ReferenceRoles) == 2 && o.ReferenceRoles[1] != "mask") {
			return fmt.Errorf("order_input.reference_roles %v must be [\"image\"] or [\"image\", \"mask\"]", o.ReferenceRoles)
		}
	}
	switch o.Reference.Format {
	case RefFormatPNGRGB8:
		if o.Reference.Width == 0 || o.Reference.Height == 0 || o.Reference.MaxBytes <= 0 {
			return errors.New("order_input.reference is malformed")
		}
	case RefFormatImage10M:
		if o.Reference.MaxBytes < 0 {
			return errors.New("order_input.reference.max_bytes must be non-negative")
		}
	default:
		return errors.New("order_input.reference is malformed")
	}
	if o.Lora != nil {
		if err := o.Lora.validate(); err != nil {
			return fmt.Errorf("order_input.lora: %w", err)
		}
	}
	return nil
}

// The rejection reasons the reference form adds.
const (
	ReasonNegativePromptNotEmpty = "negative_prompt_not_empty"
	ReasonReferenceEncoding      = "reference_encoding"
	ReasonReferencePNG           = "reference_png"
	ReasonReferenceCount         = "reference_count"
)

// RefInput is one parsed imgvid-ref-v1 input: the base members and the reference strings as written, and for an
// entry with a lora block the LoRA list in order (non-nil, possibly empty).
type RefInput struct {
	Input
	ReferenceImages []string
	Loras           []LoraRef
}

var refInputKeys = []string{"prompt", "negative_prompt", "seed", "guidance_milli", "reference_images"}

// ParseRefInput reads an imgvid-ref-v1 input, refusing it for the first rule broken (section 2). An entry with a
// lora block takes the six-member input of wire ANCHOR_DIFFUSION_LORA_V1 section 2: loras is one of the members for
// unknown_key and missing_key, its type is checked in the same step as the other members' types, and its own rules
// come after the reference images.
func ParseRefInput(raw []byte, spec *OrderInputSpec) (RefInput, error) {
	keys := refInputKeys
	if spec.Lora != nil {
		keys = loraInputKeys
	}
	if !utf8.Valid(raw) {
		return RefInput{}, &InputError{ReasonInvalidUTF8}
	}
	if jsonTooDeep(raw) {
		return RefInput{}, &InputError{ReasonNotJSON}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		return RefInput{}, &InputError{ReasonNotJSON}
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return RefInput{}, &InputError{ReasonNotJSON}
	}
	if _, ok := document.(map[string]any); !ok {
		return RefInput{}, &InputError{ReasonNotObject}
	}
	members, err := objectMembers(raw)
	if err != nil {
		return RefInput{}, err
	}
	if spec.isP1Mode() {
		if _, hasMask := members["mask"]; hasMask {
			return RefInput{}, &InputError{ReasonMaskNotSupported}
		}
	}
	for name := range members {
		if spec.AllowStrengthMilli && name == "strength_milli" {
			continue
		}
		if !slicesContains(keys, name) {
			return RefInput{}, &InputError{ReasonUnknownKey}
		}
	}
	for _, name := range keys {
		if _, ok := members[name]; !ok {
			return RefInput{}, &InputError{ReasonMissingKey}
		}
	}
	var input RefInput
	var seed string
	if !isJSONString(members["prompt"]) || json.Unmarshal(members["prompt"], &input.Prompt) != nil {
		return RefInput{}, &InputError{ReasonWrongType}
	}
	negRaw := bytes.TrimSpace(members["negative_prompt"])
	if spec.allowsNullNegativePrompt() && bytes.Equal(negRaw, []byte("null")) {
		input.NegativePrompt = ""
		input.NegativePromptNil = true
	} else if isJSONString(members["negative_prompt"]) && json.Unmarshal(members["negative_prompt"], &input.NegativePrompt) == nil {
		input.NegativePromptNil = false
	} else {
		return RefInput{}, &InputError{ReasonWrongType}
	}
	if !isJSONString(members["seed"]) || json.Unmarshal(members["seed"], &seed) != nil {
		return RefInput{}, &InputError{ReasonWrongType}
	}
	guidance := members["guidance_milli"]
	if !looksLikeInteger(guidance) {
		return RefInput{}, &InputError{ReasonWrongType}
	}
	rawStrength, hasStrength := members["strength_milli"]
	if hasStrength && !looksLikeInteger(rawStrength) {
		return RefInput{}, &InputError{ReasonWrongType}
	}
	refsRaw := bytes.TrimSpace(members["reference_images"])
	var items []json.RawMessage
	if len(refsRaw) == 0 || refsRaw[0] != '[' || json.Unmarshal(refsRaw, &items) != nil {
		return RefInput{}, &InputError{ReasonWrongType}
	}
	input.ReferenceImages = make([]string, 0, len(items))
	for _, item := range items {
		var s string
		if !isJSONString(item) || json.Unmarshal(item, &s) != nil {
			return RefInput{}, &InputError{ReasonWrongType}
		}
		input.ReferenceImages = append(input.ReferenceImages, s)
	}
	var loras []loraElement
	allowDefaultLoraScale := spec.Lora != nil && (spec.Lora.AllowDefaultScale || spec.isP1Mode())
	if spec.Lora != nil {
		var ok bool
		if loras, ok = parseLoraElementsWithOptions(members["loras"], allowDefaultLoraScale); !ok {
			return RefInput{}, &InputError{ReasonWrongType}
		}
	}
	if !escapesArePaired(members["prompt"]) || (!input.NegativePromptNil && !escapesArePaired(members["negative_prompt"])) || !escapesArePaired(members["seed"]) {
		return RefInput{}, &InputError{ReasonInvalidUTF8}
	}
	if input.Prompt == "" {
		return RefInput{}, &InputError{ReasonPromptEmpty}
	}
	if !seedText.MatchString(seed) {
		return RefInput{}, &InputError{ReasonSeedFormat}
	}
	value, err := strconv.ParseUint(seed, 10, 64)
	if err != nil || value >= 1<<63 {
		return RefInput{}, &InputError{ReasonSeedRange}
	}
	input.Seed = value
	milli, err := strconv.ParseInt(string(bytes.TrimSpace(guidance)), 10, 64)
	if err != nil || milli < spec.GuidanceMilliMin || milli > spec.GuidanceMilliMax {
		return RefInput{}, &InputError{ReasonGuidanceRange}
	}
	input.GuidanceMilli = milli
	if spec.NegativePrompt == "empty" && (input.NegativePromptNil || input.NegativePrompt != "") {
		return RefInput{}, &InputError{ReasonNegativePromptNotEmpty}
	}
	if spec.isP1Mode() && len(input.ReferenceImages) > 1 {
		return RefInput{}, &InputError{ReasonMaskNotSupported}
	}
	if hasStrength {
		if len(input.ReferenceImages) == 0 {
			return RefInput{}, &InputError{ReasonStrengthForbidden}
		}
		sm, sErr := strconv.ParseInt(string(bytes.TrimSpace(rawStrength)), 10, 64)
		if sErr != nil || sm <= 0 || sm > 1000 {
			return RefInput{}, &InputError{ReasonStrengthRange}
		}
		input.StrengthMilli = uint64(sm)
	}
	for _, s := range input.ReferenceImages {
		if err := checkReference(s, spec); err != nil {
			return RefInput{}, err
		}
	}
	if spec.Lora != nil {
		if input.Loras, err = checkLorasWithOptions(loras, spec.Lora, allowDefaultLoraScale); err != nil {
			return RefInput{}, err
		}
	}
	return input, nil
}

// checkReference applies section 3: canonical standard base64, then the PNG rules.
func checkReference(s string, spec *OrderInputSpec) error {
	if s == "" || len(s)%4 != 0 {
		return &InputError{ReasonReferenceEncoding}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alpha := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'
		if !alpha && !(c == '=' && i >= len(s)-2) {
			return &InputError{ReasonReferenceEncoding}
		}
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return &InputError{ReasonReferenceEncoding}
	}
	if spec.Reference.Format == RefFormatImage10M {
		if CheckReferenceImage10MB(b, spec.Reference.Width, spec.Reference.Height, spec.Reference.MaxBytes) != nil {
			return &InputError{ReasonReferencePNG}
		}
		return nil
	}
	if CheckReferencePNG(b, spec.Reference.Width, spec.Reference.Height, spec.Reference.MaxBytes) != nil {
		return &InputError{ReasonReferencePNG}
	}
	return nil
}

var pngSignature = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

// CheckReferencePNG applies the PNG rules of section 3.2 to a reference image file.
func CheckReferencePNG(b []byte, width, height uint32, maxBytes int) error {
	if len(b) > maxBytes {
		return fmt.Errorf("larger than %d bytes", maxBytes)
	}
	if !bytes.HasPrefix(b, pngSignature) {
		return errors.New("not a PNG")
	}
	type chunk struct {
		typ  string
		data []byte
	}
	var chunks []chunk
	pos := len(pngSignature)
	for {
		if pos+12 > len(b) {
			return errors.New("truncated chunk")
		}
		n := binary.BigEndian.Uint32(b[pos : pos+4])
		if n > math.MaxInt32 || uint64(pos)+12+uint64(n) > uint64(len(b)) {
			return errors.New("chunk length")
		}
		typ := b[pos+4 : pos+8]
		data := b[pos+8 : pos+8+int(n)]
		crc := crc32.NewIEEE()
		crc.Write(typ)
		crc.Write(data)
		if crc.Sum32() != binary.BigEndian.Uint32(b[pos+8+int(n):pos+12+int(n)]) {
			return errors.New("chunk CRC")
		}
		for _, c := range typ {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
				return errors.New("chunk type")
			}
		}
		chunks = append(chunks, chunk{string(typ), data})
		pos += 12 + int(n)
		if string(typ) == "IEND" {
			break
		}
	}
	if pos != len(b) {
		return errors.New("data after IEND")
	}
	nIHDR, nIEND := 0, 0
	for _, c := range chunks {
		switch c.typ {
		case "IHDR":
			nIHDR++
		case "IEND":
			nIEND++
		}
	}
	if chunks[0].typ != "IHDR" || nIHDR != 1 || nIEND != 1 || len(chunks[len(chunks)-1].data) != 0 {
		return errors.New("IHDR/IEND placement")
	}
	// The canonical reference PNG holds IHDR, IDAT and IEND only: any other chunk, critical or
	// ancillary, well-formed or not, is refused (wire section 3.2). The step checker's decoder
	// reads ancillary chunks and refuses some malformed ones, so a reference with any other chunk
	// is an order with no request, refused before it reaches the checker.
	for _, c := range chunks {
		if c.typ != "IHDR" && c.typ != "IDAT" && c.typ != "IEND" {
			return fmt.Errorf("chunk %s not allowed (a reference PNG holds IHDR, IDAT and IEND only)", c.typ)
		}
	}
	ihdr := chunks[0].data
	if len(ihdr) != 13 {
		return errors.New("IHDR length")
	}
	w, h := binary.BigEndian.Uint32(ihdr[0:4]), binary.BigEndian.Uint32(ihdr[4:8])
	if w != width || h != height {
		return fmt.Errorf("size %dx%d, the registered reference size is %dx%d", w, h, width, height)
	}
	if !bytes.Equal(ihdr[8:13], []byte{8, 2, 0, 0, 0}) {
		return errors.New("must be 8-bit RGB, not interlaced")
	}
	first, last := -1, -1
	var idat bytes.Buffer
	for i, c := range chunks {
		if c.typ == "IDAT" {
			if first < 0 {
				first = i
			} else if last != i-1 {
				return errors.New("IDAT chunks missing or not consecutive")
			}
			last = i
			idat.Write(c.data)
		}
	}
	if first < 0 {
		return errors.New("IDAT chunks missing or not consecutive")
	}
	rowLen := 1 + 3*int64(w)
	want := int64(h) * rowLen
	br := bytes.NewReader(idat.Bytes())
	zr, err := zlib.NewReader(br)
	if err != nil {
		return errors.New("image data does not inflate to the image size")
	}
	raw, err := io.ReadAll(io.LimitReader(zr, want+1))
	if err != nil || int64(len(raw)) != want {
		return errors.New("image data does not inflate to the image size")
	}
	// the stream must end exactly here (checksum read, nothing after it)
	rest, err := io.ReadAll(zr)
	if err != nil || len(rest) != 0 || br.Len() != 0 {
		return errors.New("image data does not inflate to the image size")
	}
	if zr.Close() != nil {
		return errors.New("image data does not inflate to the image size")
	}
	for y := int64(0); y < int64(h); y++ {
		if raw[y*rowLen] > 4 {
			return errors.New("row filter type")
		}
	}
	return nil
}

// AssembleRefRequest builds the full request of an imgvid-ref-v1 order (section 4): the base request plus the
// reference strings, after checking that the spec W names takes as many references as the input has.
func AssembleRefRequest(registry Registry, registrationHash string, workUnits uint64, taskType TaskType, taskID string, input RefInput) (Request, error) {
	request, err := AssembleRequest(registry, registrationHash, workUnits, taskType, taskID, input.Input)
	if err != nil {
		return Request{}, err
	}
	entry, err := registry.Entry(request.Model)
	if err != nil {
		return Request{}, err
	}
	spec, err := entry.SpecForWorkUnits(workUnits, taskType)
	if err != nil {
		return Request{}, err
	}
	if uint64(len(input.ReferenceImages)) != spec.References {
		return Request{}, &RequestError{ReasonReferenceCount}
	}
	if entry.OrderInput != nil && len(entry.OrderInput.ReferenceRoles) > 0 && len(input.ReferenceImages) > len(entry.OrderInput.ReferenceRoles) {
		return Request{}, &RequestError{ReasonReferenceCount}
	}
	request.ReferenceImages = append([]string{}, input.ReferenceImages...)
	if len(input.ReferenceImages) == 1 {
		switch {
		case input.StrengthMilli > 0:
			request.StrengthMilli = input.StrengthMilli
		case entry.StrengthMilli > 0:
			request.StrengthMilli = entry.StrengthMilli
		case entry.OrderInput != nil && entry.OrderInput.DefaultStrengthMilli > 0:
			request.StrengthMilli = entry.OrderInput.DefaultStrengthMilli
		case entry.OrderInput != nil && entry.OrderInput.AllowStrengthMilli:
			request.StrengthMilli = DefaultP1StrengthMilli
		}
	} else if len(input.ReferenceImages) == 0 && input.StrengthMilli > 0 {
		return Request{}, &InputError{ReasonStrengthForbidden}
	}
	if entry.OrderInput != nil && entry.OrderInput.Lora != nil {
		// wire ANCHOR_DIFFUSION_LORA_V1 section 4: after the reference count, the LoRA count must be the spec's.
		if uint64(len(input.Loras)) != spec.Loras {
			return Request{}, &RequestError{ReasonLoraCount}
		}
		resolved := make([]LoraRef, len(input.Loras))
		for i, l := range input.Loras {
			scale, reason := entry.ResolveAndValidateOrderLora(l.SHA256, l.ScaleMilli, request.Model, entry.WorkerModel)
			if reason != "" {
				return Request{}, &RequestError{Reason: reason}
			}
			resolved[i] = LoraRef{SHA256: l.SHA256, ScaleMilli: scale}
		}
		request.Loras = resolved
	}
	if _, effDenoise, effErr := EffectiveDenoiseSteps(entry, request); effErr != nil || effDenoise < 2 {
		return Request{}, &RequestError{ReasonEffectiveStepsTooFew}
	}
	return request, nil
}
