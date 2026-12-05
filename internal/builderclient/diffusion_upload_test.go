package builderclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// A task of anchor commitment schema version 3 uploads its delivered file
// whole as OUTPUT through UploadTaskResultObject, with the Worker-signed
// receipt and the audit path of the file's leaf in the same header. Every
// other upload still refuses OUTPUT, which belongs to the output stream.
func TestDiffusionDeliveryUpload(t *testing.T) {
	file := []byte("\x89PNG the delivered image")
	sum := sha256.Sum256(file)
	receipt := SignedInferReceipt{
		OutputHash: hex.EncodeToString(sum[:]), OutputSizeBytes: uint64(len(file)), OutputLeafCount: 1,
	}
	path := [][32]byte{{0x01}, {0x02}}
	base := UploadTaskResultRequest{
		Key:       TaskDataKey{Kind: DataKindOutput, ContentHash: hex.EncodeToString(sum[:])},
		SizeBytes: uint64(len(file)), MediaType: "image/png", Data: file,
		InferReceipt: &receipt, OutputFilePath: path,
	}
	if ok, err := validateDiffusionDelivery(base); !ok || err != nil {
		t.Fatalf("a well formed delivery was refused: %v", err)
	}

	for name, mutate := range map[string]func(*UploadTaskResultRequest){
		"a receipt without the audit path":  func(r *UploadTaskResultRequest) { r.OutputFilePath = nil },
		"an audit path without the receipt": func(r *UploadTaskResultRequest) { r.InferReceipt = nil },
		"the file is not the receipt's output_hash": func(r *UploadTaskResultRequest) {
			other := *r.InferReceipt
			other.OutputHash = strings.Repeat("ab", 32)
			r.InferReceipt = &other
		},
		"the receipt signs another size": func(r *UploadTaskResultRequest) {
			other := *r.InferReceipt
			other.OutputSizeBytes = 9
			r.InferReceipt = &other
		},
		"the receipt claims more than one leaf": func(r *UploadTaskResultRequest) {
			other := *r.InferReceipt
			other.OutputLeafCount = 2
			r.InferReceipt = &other
		},
		"a delivery that is not an OUTPUT upload": func(r *UploadTaskResultRequest) {
			r.Key.Kind = DataKindEvidenceArtifact
		},
		"an audit path longer than the field carries": func(r *UploadTaskResultRequest) {
			r.OutputFilePath = make([][32]byte, MaxOutputFilePathLength+1)
		},
	} {
		request := base
		mutate(&request)
		if _, err := validateDiffusionDelivery(request); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	// Without the version 3 members an OUTPUT upload is still refused: it
	// belongs to the output stream, which is how every text task delivers.
	plain := base
	plain.InferReceipt, plain.OutputFilePath = nil, nil
	if _, err := validateUploadTaskResultRequest(plain); err == nil || !strings.Contains(err.Error(), "UploadTaskOutputStream") {
		t.Errorf("a plain OUTPUT upload must still be refused, got %v", err)
	}
}

// The delivered file's upload is answered with the Builder's output
// confirmation, which the connect client returns checked against the object;
// a READY answer is accepted for it (a retry after the chain accepted the
// receipt), and an answer without the confirmation is refused.
func TestDiffusionDeliveryUploadReturnsTheOutputConfirmation(t *testing.T) {
	keyPair := newTaskDataTestKeyPair(t)
	file := []byte("\x89PNG the delivered image")
	sum := sha256.Sum256(file)
	key := TaskDataKey{TaskHash: strings.Repeat("22", 32), SessionID: strings.Repeat("11", 32), TaskID: taskDataTestTaskID,
		Kind: DataKindOutput, ContentHash: hex.EncodeToString(sum[:])}
	digest, err := TaskDataUploadBodyDigest(key, uint64(len(file)), "image/png")
	if err != nil {
		t.Fatal(err)
	}
	receipt := SignedInferReceipt{OutputHash: key.ContentHash, OutputSizeBytes: uint64(len(file)), OutputLeafCount: 1}
	request := UploadTaskResultRequest{Key: key, SizeBytes: uint64(len(file)), MediaType: "image/png", Data: file,
		Auth: taskDataTestRequestAuth(t, keyPair, "UploadTaskResultObject", key, digest), InferReceipt: &receipt,
		OutputFilePath: [][32]byte{{0x01}, {0x02}}}
	confirmation := StorageConfirmation{SchemaVersion: 1, ChainID: "chain-A", BuilderOperator: keyPair.address(t),
		ServiceAuthorizationNonce: 9, Key: key, SizeBytes: uint64(len(file)), RetentionUntilHeight: 900}
	signing, err := StorageConfirmationSigningHash(confirmation)
	if err != nil {
		t.Fatal(err)
	}
	confirmation.Signature = keyPair.sign(t, signing)
	wireConfirmation := &nexusv1.BuilderStorageConfirmationV1{SchemaVersion: 1, ChainId: "chain-A", BuilderOperatorAddress: keyPair.address(t),
		ServiceAuthorizationNonce: 9, ObjectRef: taskDataKeyToProto(key), SizeBytes: uint64(len(file)), RetentionUntilHeight: 900,
		ServiceSignature: confirmation.Signature}

	for name, c := range map[string]struct {
		readiness    TaskDataReadiness
		confirmation *nexusv1.BuilderStorageConfirmationV1
		wantErr      bool
	}{
		"stored":                  {readiness: TaskDataStored, confirmation: wireConfirmation},
		"ready after the receipt": {readiness: TaskDataReady, confirmation: wireConfirmation},
		"no confirmation":         {readiness: TaskDataStored, wantErr: true},
		"a confirmation for other": {readiness: TaskDataStored, confirmation: func() *nexusv1.BuilderStorageConfirmationV1 {
			c := proto.Clone(wireConfirmation).(*nexusv1.BuilderStorageConfirmationV1)
			c.SizeBytes++
			return c
		}(), wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			server := newTaskDataTestServer(t, &taskDataTestHandler{upload: func(_ context.Context, stream *connect.ClientStream[nexusv1.UploadTaskResultObjectRequest]) (*connect.Response[nexusv1.UploadTaskResultObjectResponse], error) {
				if !stream.Receive() {
					return nil, stream.Err()
				}
				header := stream.Msg().GetHeader()
				if header.GetInferReceipt() == nil || len(header.GetOutputFilePath()) != 2 {
					t.Error("the header lost the receipt or the audit path")
				}
				for stream.Receive() {
				}
				metadata := &nexusv1.TaskDataObjectMetadataV1{ObjectRef: taskDataKeyToProto(key), SizeBytes: uint64(len(file)), MediaType: "image/png",
					Readiness: nexusv1.TaskDataObjectReadinessV1(c.readiness)}
				if c.readiness == TaskDataReady {
					metadata.ChunkLengths, metadata.OutputLeafCount = []uint32{uint32(len(file))}, 1
				}
				return connect.NewResponse(&nexusv1.UploadTaskResultObjectResponse{Accepted: true, Metadata: metadata, OutputConfirmation: c.confirmation}), stream.Err()
			}})
			metadata, err := newTestTaskDataClient(server.Client(), "").UploadTaskResultObject(context.Background(), server.URL, request)
			if c.wantErr {
				if err == nil {
					t.Fatal("accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if metadata.OutputConfirmation == nil || metadata.OutputConfirmation.Key != key || metadata.OutputConfirmation.RetentionUntilHeight != 900 {
				t.Fatalf("confirmation = %+v", metadata.OutputConfirmation)
			}
		})
	}
}

// A diffusion profile requires exactly the anchor opening at commitment schema
// 3, and the receipt builder accepts that single commitment; the text check is
// unchanged and still refuses it.
func TestDiffusionEvidenceRequirements(t *testing.T) {
	good := []InferEvidenceRequirement{{EvidenceKind: nodewire.EvidenceKindWorkerAnchorOpening, CommitmentSchemaVersion: 3, MaxEncodedSizeBytes: 1 << 30}}
	if err := ValidateDiffusionEvidenceRequirements(good); err != nil {
		t.Fatal(err)
	}
	commitment := []EvidenceCommitment{{EvidenceKind: nodewire.EvidenceKindWorkerAnchorOpening, EvidenceHashOrRoot: codec.HashBytes([]byte("root")), EncodedSizeBytes: 4096}}
	if err := ValidateProfileEvidenceCommitments(good, commitment); err != nil {
		t.Fatalf("the diffusion commitment was refused: %v", err)
	}
	if err := ValidateWorkerEvidenceRequirementsV3(good); err == nil {
		t.Error("the text requirement check accepted a diffusion profile")
	}
	for name, requirements := range map[string][]InferEvidenceRequirement{
		"schema 1":      {{EvidenceKind: nodewire.EvidenceKindWorkerAnchorOpening, CommitmentSchemaVersion: 1, MaxEncodedSizeBytes: 1}},
		"no size bound": {{EvidenceKind: nodewire.EvidenceKindWorkerAnchorOpening, CommitmentSchemaVersion: 3}},
		"text shape":    WorkerEvidenceRequirementsV3(),
		"none":          nil,
		"schema 3 beside the text openings": append(WorkerEvidenceRequirementsV3(),
			InferEvidenceRequirement{EvidenceKind: nodewire.EvidenceKindWorkerAnchorOpening, CommitmentSchemaVersion: 3, MaxEncodedSizeBytes: 1}),
	} {
		if err := ValidateDiffusionEvidenceRequirements(requirements); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Schema 3 is not accepted beside the text openings by the receipt check.
	text := append(WorkerEvidenceRequirementsV3(), InferEvidenceRequirement{EvidenceKind: nodewire.EvidenceKindWorkerAnchorOpening, CommitmentSchemaVersion: 3, MaxEncodedSizeBytes: 1 << 30})
	commitments := []EvidenceCommitment{
		{EvidenceKind: nodewire.EvidenceKindWorkerValueOpening, EvidenceHashOrRoot: codec.HashBytes([]byte("v")), EncodedSizeBytes: 1},
		{EvidenceKind: nodewire.EvidenceKindWorkerTokenOpening, EvidenceHashOrRoot: codec.HashBytes([]byte("t")), EncodedSizeBytes: 1},
		commitment[0],
	}
	if err := ValidateProfileEvidenceCommitments(text, commitments); err == nil {
		t.Error("schema 3 was accepted as a text anchor requirement")
	}
}
