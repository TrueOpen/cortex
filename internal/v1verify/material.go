package v1verify

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/evidencebundle"
	"github.com/TrueOpen/cortex/internal/nodewire"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Facts are what the chain states about a sampled task, against which the
// downloaded material is checked (plan 包 C 第 3 条, C4 §1.4). Every member
// comes from the chain, never from the Task Builder or the Worker.
type Facts struct {
	TaskType          sharedv1.TaskType
	AcceptedTaskHash  []byte
	AcceptedInputHash []byte
	ModelID           []byte
	ProfileVersion    uint32
	// Receipt is the accepted InferReceipt.
	Receipt *taskv1.InferReceiptState
	// Billing is the task's public billing check attestation; nil when the
	// chain has none (no V1 billing record).
	Billing *taskv1.QueryTaskBillingAttestationResponse
}

// Download is what the holding Task Builder handed out: the locked envelope
// (fetched by versionId) and the per-object audit key.
type Download struct {
	Envelope []byte
	Key      auditmaterial.Key
}

// CheckError is a material that failed one of the checks before use. Item is
// the C4 §1.4 item (auditmaterial.Item*); every one of them is reported
// BUILDER_UNAVAILABLE (C2 §6.1 第 3 条: cause A, or cause B the holder rules
// on after its own re-check), so the holding Task Builder runs the same
// checks and either rules an infrastructure fault or a corrupt material.
type CheckError struct {
	Item uint32
	Err  error
}

func (e *CheckError) Error() string {
	return fmt.Sprintf("material check item %d: %v", e.Item, e.Err)
}

func (e *CheckError) Unwrap() error { return e.Err }

// KeyMismatchError: the audit key the holder handed out does not match the
// locked key_fingerprint, while the envelope matches the lock. Not a corrupt
// material: retried, and reported only as a transport failure near the
// deadline.
type KeyMismatchError struct{}

func (*KeyMismatchError) Error() string {
	return "the audit key the holder handed out differs from the locked key_fingerprint (the envelope itself matches the lock)"
}

func checkFail(item uint32, format string, args ...any) error {
	return &CheckError{Item: item, Err: fmt.Errorf(format, args...)}
}

// ErrWorkerEvidenceInvalid marks a material that passed every check against
// the chain but whose content contradicts itself when recomputed: reported
// WORKER_EVIDENCE_INVALID, which hands the task to the reference group.
var ErrWorkerEvidenceInvalid = errors.New("the Worker evidence is internally inconsistent")

// ErrWorkerEvidenceForged is the part of ErrWorkerEvidenceInvalid that is
// provable from the Worker's own signed data alone (a signature, hash or
// commitment that does not match the content it binds; LEAD_DECISIONS 第 3
// 条): a reference Verifier concludes such a task HARD_REJECT instead of only
// reporting it. errors.Is(err, ErrWorkerEvidenceInvalid) holds for it too.
var ErrWorkerEvidenceForged = fmt.Errorf("%w: a contradiction provable from the Worker's signed commitments", ErrWorkerEvidenceInvalid)

// IsMediaOutput reports whether output.bin of the task type is the delivered
// file (its SHA-256 is the receipt's output_hash). A text or ASR output is
// bound by the token evidence instead: the receipt's output_hash is a stream
// root over chunk boundaries the bundle does not carry.
func IsMediaOutput(t sharedv1.TaskType) bool {
	switch t {
	case sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION,
		sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION:
		return true
	}
	return false
}

// CheckMaterial runs the checks a Verifier must make before it uses the
// material (plan 包 C 第 3 条, 第 3 节第 8 条), in the holder's order so that
// an honest holder's re-check reaches the same answer:
//
//  1. the envelope's length and SHA-256 equal MaterialLockState size_bytes and
//     bundle_hash, the key's fingerprint equals key_fingerprint, and every
//     chunk opens;
//  2. the container unpacks and SHA-256(input.bin) equals the task's
//     accepted_input_hash;
//  3. an image, video or speech generation task's output.bin equals the
//     receipt's output_hash and output_size_bytes;
//  4. the receipt's WORKER_TOKEN_OPENING and WORKER_VALUE_OPENING commitments
//     recompute from the evidence files.
//
// On success the decoded bundle is returned; the caller zeroes it.
func CheckMaterial(chainID string, taskID [32]byte, lock *taskv1.MaterialLockState, facts Facts, d Download, maxPlain uint64) (auditmaterial.Bundle, error) {
	if lock == nil || len(lock.GetBundleHash()) != 32 {
		return auditmaterial.Bundle{}, fmt.Errorf("the chain has no locked material")
	}
	if uint64(len(d.Envelope)) != lock.GetSizeBytes() {
		return auditmaterial.Bundle{}, checkFail(auditmaterial.ItemOuter, "envelope is %d bytes, the chain locked %d", len(d.Envelope), lock.GetSizeBytes())
	}
	if sum := sha256.Sum256(d.Envelope); !bytes.Equal(sum[:], lock.GetBundleHash()) {
		return auditmaterial.Bundle{}, checkFail(auditmaterial.ItemOuter, "envelope SHA-256 %x differs from the locked bundle_hash", sum)
	}
	if fp := auditmaterial.Fingerprint(chainID, taskID, d.Key); !bytes.Equal(fp[:], lock.GetKeyFingerprint()) {
		// The locked envelope arrived intact; only the key the holder handed
		// out is wrong. The object is not corrupt (the holder's re-check
		// would find it valid), so this is not reported at once: it is a
		// failure of the holder's answer, retried (round 4, N6).
		return auditmaterial.Bundle{}, &KeyMismatchError{}
	}
	plain, err := auditmaterial.Open(chainID, taskID, d.Key, d.Envelope)
	if err != nil {
		return auditmaterial.Bundle{}, checkFail(auditmaterial.ItemOuter, "open the envelope: %v", err)
	}
	// The container is judged against the protocol's limit, never this
	// node's own (max_bundle_bytes bounds the download, before any byte is
	// read): a local limit must not turn an intact material into a report
	// (round 4, N6).
	_ = maxPlain
	bundle, err := auditmaterial.Unpack(plain, auditmaterial.MaxEnvelopeBytes)
	auditmaterial.ZeroBytes(plain)
	if err != nil {
		return auditmaterial.Bundle{}, checkFail(auditmaterial.ItemInput, "unpack: %v", err)
	}
	if err := checkContents(chainID, taskID, bundle, facts); err != nil {
		bundle.Zero()
		return auditmaterial.Bundle{}, err
	}
	return bundle, nil
}

func checkContents(chainID string, taskID [32]byte, b auditmaterial.Bundle, facts Facts) error {
	input, ok := b.Get(auditmaterial.InputName)
	if !ok {
		return checkFail(auditmaterial.ItemInput, "bundle has no %s", auditmaterial.InputName)
	}
	if len(facts.AcceptedInputHash) != 32 {
		return fmt.Errorf("the chain states no accepted_input_hash")
	}
	if sum := sha256.Sum256(input); !bytes.Equal(sum[:], facts.AcceptedInputHash) {
		return checkFail(auditmaterial.ItemInput, "%s differs from the order input", auditmaterial.InputName)
	}
	r := facts.Receipt
	if r == nil {
		return fmt.Errorf("the chain states no accepted receipt")
	}
	output, hasOutput := b.Get(auditmaterial.OutputName)
	if _, hasRef := b.Get(auditmaterial.OutputRefName); hasRef {
		return checkFail(auditmaterial.ItemOutput, "%s is not accepted in V1", auditmaterial.OutputRefName)
	}
	if !hasOutput {
		return checkFail(auditmaterial.ItemOutput, "bundle has no %s", auditmaterial.OutputName)
	}
	if IsMediaOutput(facts.TaskType) {
		if sum := sha256.Sum256(output); uint64(len(output)) != r.GetOutputSizeBytes() || !bytes.Equal(sum[:], r.GetOutputHash()) {
			return checkFail(auditmaterial.ItemOutput, "%s differs from the receipt output", auditmaterial.OutputName)
		}
	}
	tokens, values := 0, 0
	for _, c := range r.GetRequiredEvidenceCommitments() {
		var err error
		switch c.GetEvidenceKind() {
		case sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_TOKEN_OPENING:
			tokens++
			err = checkTokenCommitment(b, chainID, taskID, facts.AcceptedTaskHash, r, c.GetEvidenceHashOrRoot())
		case sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_VALUE_OPENING:
			values++
			err = checkValueCommitment(b, chainID, taskID, facts.AcceptedTaskHash, r, c.GetEvidenceHashOrRoot())
		default:
			// WORKER_ANCHOR_OPENING (item 5) is checked by the step recompute.
			continue
		}
		if err != nil {
			return &CheckError{Item: auditmaterial.ItemTextRoot, Err: err}
		}
	}
	if !IsMediaOutput(facts.TaskType) && (tokens != 1 || values != 1) {
		// A text or ASR receipt binds its output by exactly one token and one
		// value commitment (round 1, 问题 17). The receipt is the chain's, so
		// this is not the material's fault: this node refuses to judge it.
		return fmt.Errorf("the accepted text receipt carries %d token and %d value commitments, want one of each", tokens, values)
	}
	return nil
}

// Evidence file names inside the bundle (the Worker's layout, daemon
// auditmat.go): per kind ("token", "value") the exact manifest bytes and each
// artifact.
func evidenceManifestName(kind string) string     { return "evidence-" + kind + ".manifest" }
func evidenceArtifactName(kind, id string) string { return "evidence-" + kind + "-" + id }

// workerManifest parses a manifest strictly, checks its artifact list is
// exactly want and every file has the manifest's size, and returns the
// evidence_schema_hash and the files.
func workerManifest(b auditmaterial.Bundle, kind, evidenceKind string, want []string) ([]byte, map[string][]byte, error) {
	raw, ok := b.Get(evidenceManifestName(kind))
	if !ok {
		return nil, nil, fmt.Errorf("bundle has no %s", evidenceManifestName(kind))
	}
	m, err := evidencebundle.Decode(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %v", evidenceManifestName(kind), err)
	}
	if m.EvidenceKind != evidenceKind || m.ProducerKind != "WORKER" {
		return nil, nil, fmt.Errorf("%s is a %s manifest of a %s", evidenceManifestName(kind), m.EvidenceKind, m.ProducerKind)
	}
	if len(m.Artifacts) != len(want) {
		return nil, nil, fmt.Errorf("%s lists %d artifacts, want %d", evidenceManifestName(kind), len(m.Artifacts), len(want))
	}
	files := make(map[string][]byte, len(want))
	for i, id := range want {
		a := m.Artifacts[i]
		if a.ID != id {
			return nil, nil, fmt.Errorf("%s artifact %d is %q, want %q", evidenceManifestName(kind), i, a.ID, id)
		}
		data, ok := b.Get(evidenceArtifactName(kind, id))
		if !ok {
			return nil, nil, fmt.Errorf("bundle has no %s", evidenceArtifactName(kind, id))
		}
		size, err := a.SizeBytes()
		if err != nil || uint64(len(data)) != size {
			return nil, nil, fmt.Errorf("%s is %d bytes, its manifest says %s", evidenceArtifactName(kind, id), len(data), a.Size)
		}
		files[id] = data
	}
	schema, err := hexHash32(m.EvidenceSchemaHash)
	if err != nil {
		return nil, nil, fmt.Errorf("%s evidence_schema_hash: %v", evidenceManifestName(kind), err)
	}
	return schema, files, nil
}

// TextEvidence is the A- and B-level Worker evidence of a text bundle that
// passed CheckMaterial.
type TextEvidence struct {
	InputTokenIDs     []uint32
	GeneratedTokenIDs []uint32
	GenerationParams  []byte
	WorkerValuesRaw   []byte
}

// ReadTextEvidence returns the token ids, generation params and Worker
// values of a checked text bundle.
func ReadTextEvidence(b auditmaterial.Bundle) (TextEvidence, error) {
	var out TextEvidence
	get := func(kind, id string) ([]byte, error) {
		data, ok := b.Get(evidenceArtifactName(kind, id))
		if !ok {
			return nil, fmt.Errorf("%w: bundle has no %s", ErrWorkerEvidenceInvalid, evidenceArtifactName(kind, id))
		}
		return data, nil
	}
	in, err := get("token", "input_token_ids")
	if err != nil {
		return out, err
	}
	gen, err := get("token", "generated_token_ids")
	if err != nil {
		return out, err
	}
	if out.GenerationParams, err = get("token", "generation_params"); err != nil {
		return out, err
	}
	if out.WorkerValuesRaw, err = get("value", "worker_values"); err != nil {
		return out, err
	}
	if out.InputTokenIDs, err = nodewire.DecodeTokenIDs(in); err != nil {
		return out, fmt.Errorf("%w: input_token_ids: %v", ErrWorkerEvidenceInvalid, err)
	}
	if out.GeneratedTokenIDs, err = nodewire.DecodeTokenIDs(gen); err != nil {
		return out, fmt.Errorf("%w: generated_token_ids: %v", ErrWorkerEvidenceInvalid, err)
	}
	return out, nil
}

func checkTokenCommitment(b auditmaterial.Bundle, chainID string, taskID [32]byte, taskHash []byte, r *taskv1.InferReceiptState, want []byte) error {
	schema, files, err := workerManifest(b, "token", evidencebundle.KindWorkerTokenOpening,
		[]string{"generated_token_ids", "generation_params", "input_token_ids"})
	if err != nil {
		return err
	}
	params := files["generation_params"]
	if got := nodewire.GenerationParamsDigest(params); !bytes.Equal(got[:], r.GetGenerationParamsDigest()) {
		return fmt.Errorf("generation_params does not hash to the receipt's generation_params_digest")
	}
	inputIDs, err := nodewire.DecodeTokenIDs(files["input_token_ids"])
	if err != nil {
		return fmt.Errorf("input_token_ids: %v", err)
	}
	generatedIDs, err := nodewire.DecodeTokenIDs(files["generated_token_ids"])
	if err != nil {
		return fmt.Errorf("generated_token_ids: %v", err)
	}
	if uint64(len(generatedIDs)) != r.GetGeneratedTokenCount() {
		return fmt.Errorf("generated_token_ids holds %d ids, the receipt's generated_token_count is %d", len(generatedIDs), r.GetGeneratedTokenCount())
	}
	inputHash, err := nodewire.InputTokenIDsHash(inputIDs)
	if err != nil {
		return err
	}
	generatedHash, err := nodewire.GeneratedTokenIDsHash(generatedIDs)
	if err != nil {
		return err
	}
	commitment := nodewire.WorkerTokenCommitmentV1{
		SchemaVersion: nodewire.WorkerTokenCommitmentSchemaVersionV1, ChainID: chainID, TaskID: taskID[:], AcceptedTaskHash: taskHash,
		WorkerOperatorAddress: r.GetWinnerWorker(), GenerationParamsDigest: r.GetGenerationParamsDigest(), EvidenceSchemaHash: schema,
		OutputHash: r.GetOutputHash(), OutputSizeBytes: r.GetOutputSizeBytes(), OutputLeafCount: r.GetOutputLeafCount(),
		GeneratedTokenCount: r.GetGeneratedTokenCount(), InputTokenIDsHash: inputHash[:], GeneratedTokenIDsHash: generatedHash[:],
		InputTokenIDsSizeBytes: uint64(len(files["input_token_ids"])), GeneratedTokenIDsSizeBytes: uint64(len(files["generated_token_ids"])),
	}
	// finish_reason is not on chain (a Task Builder takes it from the sealed
	// stream); the commitment hashes the whole preimage, so a match on any
	// value fixes every field, the token ids included.
	for _, reason := range nodewire.SuccessfulFinishReasonsV1() {
		commitment.FinishReason = reason
		digest, _, err := nodewire.WorkerTokenCommitment(commitment)
		if err != nil {
			return fmt.Errorf("token commitment: %v", err)
		}
		if bytes.Equal(digest[:], want) {
			return nil
		}
	}
	return fmt.Errorf("the token evidence does not recompute to the receipt's WORKER_TOKEN_OPENING commitment")
}

func checkValueCommitment(b auditmaterial.Bundle, chainID string, taskID [32]byte, taskHash []byte, r *taskv1.InferReceiptState, want []byte) error {
	schema, files, err := workerManifest(b, "value", evidencebundle.KindWorkerValueOpening, []string{"worker_values"})
	if err != nil {
		return err
	}
	values := files["worker_values"]
	topK, err := nodewire.WorkerValuesTopK(values)
	if err != nil {
		return fmt.Errorf("worker_values: %v", err)
	}
	binding := nodewire.WorkerValueBindingV1{ChainID: chainID, TaskID: taskID[:], AcceptedTaskHash: taskHash,
		WorkerOperatorAddress: r.GetWinnerWorker(), RequiredTopK: topK}
	decoded, err := nodewire.DecodeWorkerValues(binding, values)
	if err != nil {
		return fmt.Errorf("worker_values: %v", err)
	}
	if uint64(len(decoded)) != r.GetGeneratedTokenCount() {
		return fmt.Errorf("worker_values has %d leaves, the receipt's generated_token_count is %d", len(decoded), r.GetGeneratedTokenCount())
	}
	root, err := nodewire.WorkerValueRoot(binding, decoded)
	if err != nil {
		return fmt.Errorf("worker_values root: %v", err)
	}
	digest, _, err := nodewire.WorkerValueCommitmentV3Digest(nodewire.WorkerValueCommitmentV3{
		SchemaVersion: nodewire.WorkerValueCommitmentSchemaVersionV3, ChainID: chainID, TaskID: taskID[:], AcceptedTaskHash: taskHash,
		WorkerOperatorAddress: r.GetWinnerWorker(), EvidenceSchemaHash: schema, WorkerValueRoot: root[:],
		WorkerValuesEncodedSizeBytes: uint64(len(values)),
	})
	if err != nil {
		return fmt.Errorf("value commitment: %v", err)
	}
	if !bytes.Equal(digest[:], want) {
		return fmt.Errorf("the value evidence does not recompute to the receipt's WORKER_VALUE_OPENING commitment")
	}
	return nil
}

func hexHash32(text string) ([]byte, error) {
	id, err := ParseTaskID(text)
	if err != nil {
		return nil, fmt.Errorf("not a canonical 32-byte hex")
	}
	return id[:], nil
}
