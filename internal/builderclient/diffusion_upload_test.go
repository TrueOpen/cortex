package builderclient

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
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
