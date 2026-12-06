package txclient

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/signer"
)

// A file:// keystore node signs through signer.LocalSigner, which decodes each
// payload as strict ProtoJSON of the generated Msg its type URL names. Every
// payload this package builds must survive that, or the node finds out at the
// first submission on a live chain (the diffusion Worker's
// MsgSubmitAnchorOpening is how it was found).
func TestCosmosSignerWithLocalSignerSignsNodeMsgs(t *testing.T) {
	const password = "testpassword"
	keystore, err := signer.EncryptKeystoreV3(strings.Repeat("01", 32), []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "service.json"), keystore, 0o600); err != nil {
		t.Fatal(err)
	}
	local, err := signer.NewLocalSigner(dir, []byte(password), "trueopen", []signer.KeyRef{{Ref: "service.json"}})
	if err != nil {
		t.Fatal(err)
	}
	address, _ := local.AddressFor("service.json")
	cosmos := NewCosmosSigner(CosmosSignerConfig{Client: local, KeyRef: "service.json", SignerAddress: address})

	opening := SubmitAnchorOpeningMessage{
		TaskID: ProtoBytes32(strings.Repeat("11", 32)), Positions: []ProtoUint64{0x174577600d9bf64d, 0xfa0920fc525f5502},
		OpeningHash: ProtoBytes32(strings.Repeat("33", 32)), OpeningSizeBytes: 4096,
		OpeningURI: "https://worker.example/openings/a.ivo", SubmitterAddress: address,
		AnchorCommitURI: "https://worker.example/inputs/a.json",
	}
	for kind, value := range map[Kind]any{
		MsgSubmitAnchorOpening:   opening,
		MsgReportDataUnavailable: validReport(),
		MsgSubmitInferReceipt:    validSubmitInferReceiptMessage(),
		MsgSubmitVerifyCommit:    validSubmitVerifyCommitMessage(),
		MsgSubmitVerifyResult:    validSubmitVerifyResultMessage(),
		MsgRegisterModelProfile:  validRegisterModelProfileMessage(),
	} {
		t.Run(string(kind), func(t *testing.T) {
			payload, err := MarshalMessage(kind, value)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := cosmos.Sign(context.Background(), SignRequest{
				ChainID: "trueopen-devnet-1", Kind: kind, Payload: payload, GasPayer: address,
				Fee: Coin{Amount: 1000, Denom: "uusdc"}, AccountNumber: 3, AccountSequence: 9, GasLimit: 250000,
			})
			if err != nil {
				t.Fatalf("Sign: %v\npayload: %s", err, payload)
			}
			if len(raw) == 0 || !strings.Contains(string(raw), string(kind)) {
				t.Fatalf("TxRaw does not carry the %s message", kind)
			}
		})
	}
}
