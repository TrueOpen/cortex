package modelregistry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/keepercontract"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
)

func TestRegistrationDigestSignerUsesOperatorIdentity(t *testing.T) {
	var captured signer.DigestRequest
	digestSigner := signer.DigestSignerFunc(func(_ context.Context, req signer.DigestRequest) ([]byte, error) {
		captured = req
		return []byte(strings.Repeat("r", 64)), nil
	})
	sign := NewRegistrationDigestSigner(digestSigner, "kms://operator", "trueopen1operator")
	signature, err := sign(context.Background(), validAdapterRegistrationMaterial())
	if err != nil {
		t.Fatalf("sign returned error: %v", err)
	}
	if signature != strings.Repeat("72", 64) || captured.KeyRef != "kms://operator" || captured.ExpectedSignerAddress != "trueopen1operator" || captured.Digest == (codec.Hash{}) {
		t.Fatalf("signature=%q request=%#v", signature, captured)
	}
}

func TestCurrentRegistrationDigestSignerSignsProvidedNodeDigest(t *testing.T) {
	want := codec.Hash{1, 2, 3}
	var captured signer.DigestRequest
	digestSigner := signer.DigestSignerFunc(func(_ context.Context, req signer.DigestRequest) ([]byte, error) {
		captured = req
		return []byte(strings.Repeat("r", 64)), nil
	})
	sign := NewCurrentRegistrationDigestSigner(digestSigner, "kms://operator", "trueopen1operator")
	signature, err := sign(context.Background(), want)
	if err != nil {
		t.Fatalf("sign returned error: %v", err)
	}
	if signature.Hex() != strings.Repeat("72", 64) || captured.Digest != want || captured.KeyRef != "kms://operator" || captured.ExpectedSignerAddress != "trueopen1operator" {
		t.Fatalf("signature=%q request=%#v", signature, captured)
	}
}

func TestRegistrationDigestSignersRejectRecoveryByte(t *testing.T) {
	digestSigner := signer.DigestSignerFunc(func(context.Context, signer.DigestRequest) ([]byte, error) {
		return make([]byte, 65), nil
	})
	if _, err := NewRegistrationDigestSigner(digestSigner, "kms://service", "trueopen1service")(context.Background(), validAdapterRegistrationMaterial()); err == nil {
		t.Fatal("legacy registration signer accepted a 65-byte recoverable signature")
	}
	if _, err := NewCurrentRegistrationDigestSigner(digestSigner, "kms://service", "trueopen1service")(context.Background(), codec.Hash{1}); err == nil {
		t.Fatal("current registration signer accepted a 65-byte recoverable signature")
	}
}

func TestCurrentRegistrationSubmitterRejectsMissingTxClient(t *testing.T) {
	_, err := NewCurrentRegistrationSubmitter(nil, TxSubmitterOptions{}).SubmitModelProfile(context.Background(), txclient.RegisterModelProfileMessage{})
	if err == nil || !strings.Contains(err.Error(), "tx client is required") {
		t.Fatalf("SubmitModelProfile error = %v, want tx client required", err)
	}
}

func TestRegistrationSubmitterBroadcastsAtomicCurrentMessage(t *testing.T) {
	tx := &recordingTxClient{obs: txclient.Observation{Accepted: true, Status: txclient.LifecycleKeeperConfirmed, TxHash: "tx-confirmed"}}
	submitter := NewCurrentRegistrationSubmitter(tx, TxSubmitterOptions{GasPayer: "trueopen1operator", FeeCap: txclient.Coin{Amount: 100, Denom: "utrueopen"}})
	message := txclient.RegisterModelProfileMessage{
		ProposerAddress: "trueopen1operator", Profile: validCurrentManifestInput().Profile,
	}
	if _, err := submitter.SubmitModelProfile(context.Background(), message); err != nil {
		t.Fatalf("SubmitModelProfile error = %v", err)
	}
	if len(tx.requests) != 1 || tx.requests[0].Kind != txclient.MsgRegisterModelProfile || tx.requests[0].TaskID != "model-profile-registration:"+message.Profile.ModelID.Hex()+"/1" {
		t.Fatalf("registration request = %#v", tx.requests)
	}
}

func TestTxSupportConfirmerRefusesOperatorDeclarationAndStillSubmitsDailyConfirmation(t *testing.T) {
	ctx := context.Background()
	tx := &recordingTxClient{obs: txclient.Observation{Accepted: true, Status: txclient.LifecycleKeeperConfirmed, TxHash: "tx-support", IncludedHeight: 55}}
	signCalls := 0
	digestSigner := signer.DigestSignerFunc(func(_ context.Context, req signer.DigestRequest) ([]byte, error) {
		signCalls++
		if req.KeyRef != "kms://service" || req.ExpectedSignerAddress != "trueopen1service" || req.Digest == (codec.Hash{}) {
			t.Fatalf("digest request = %#v", req)
		}
		return []byte(strings.Repeat("s", 64)), nil
	})
	confirmer := NewTxSupportConfirmer(tx, TxSupportConfirmerOptions{
		ChainID: "chain-1", OperatorAddress: "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc",
		Signer: digestSigner, ServiceKeyRef: "kms://service", ServiceAddress: "trueopen1service",
		ServiceIdentity: func(context.Context) (uint64, uint64, uint64, uint64, error) { return 3, 100, 1, 199, nil },
		GasPayer:        "trueopen1service", FeeCap: txclient.Coin{Amount: 25, Denom: "utrueopen"},
		SupportedModels: []string{"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"},
	})
	material := SupportMaterial{
		ModelID: "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a", ProfileVersion: "1", SupporterAddress: "trueopen1node", SupportMode: SupportModeDeclared, Supported: true,
		InferenceCapability: true, VerificationCapability: true,
	}

	if _, err := confirmer.ConfirmSupport(ctx, material); !errors.Is(err, ErrOperatorModelSupportSignatureRequired) {
		t.Fatalf("declared ConfirmSupport error = %v, want operator-signature requirement", err)
	}
	if signCalls != 0 || len(tx.requests) != 0 {
		t.Fatalf("operator declaration used service signer %d times or submitted %#v", signCalls, tx.requests)
	}

	material.SupportMode = SupportModeDaily
	material.EpochIndex = 7
	if _, err := confirmer.ConfirmSupport(ctx, material); err != nil {
		t.Fatalf("daily ConfirmSupport returned error: %v", err)
	}
	if signCalls != 1 || len(tx.requests) != 1 || tx.requests[0].Kind != txclient.MsgBatchConfirmModelSupport {
		t.Fatalf("daily confirmation sign calls = %d, tx requests = %#v", signCalls, tx.requests)
	}
	var batch txclient.BatchConfirmModelSupportMessage
	if err := json.Unmarshal(tx.requests[0].Payload, &batch); err != nil {
		t.Fatalf("decode batch request: %v", err)
	}
	if len(batch.Confirmations) != 1 || batch.Confirmations[0].OperatorAddress != "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc" ||
		batch.Confirmations[0].ServiceAuthorizationNonce != 3 || batch.Confirmations[0].ExpiryHeight != 199 ||
		batch.Confirmations[0].ServiceSignature == "" {
		t.Fatalf("batch confirmation = %#v, want current service identity and signature", batch.Confirmations)
	}
}

// Node keeps one daily support record per (epoch, operator) and rejects a second
// confirmation whose profile set differs. A confirmation that carried only the
// requested model therefore left every other configured model unrefreshed for
// the epoch, so each one must carry the complete configured set.
func TestTxSupportConfirmerDailyConfirmationCoversEveryConfiguredProfile(t *testing.T) {
	ctx := context.Background()
	tx := &recordingTxClient{obs: txclient.Observation{Accepted: true, Status: txclient.LifecycleKeeperConfirmed, TxHash: "tx-support", IncludedHeight: 55}}
	var signed []codec.Hash
	digestSigner := signer.DigestSignerFunc(func(_ context.Context, req signer.DigestRequest) ([]byte, error) {
		signed = append(signed, req.Digest)
		return []byte(strings.Repeat("s", 64)), nil
	})
	const operator = "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc"
	confirmer := NewTxSupportConfirmer(tx, TxSupportConfirmerOptions{
		ChainID: "chain-1", OperatorAddress: operator,
		Signer: digestSigner, ServiceKeyRef: "kms://service", ServiceAddress: "trueopen1service",
		ServiceIdentity: func(context.Context) (uint64, uint64, uint64, uint64, error) { return 3, 100, 1, 199, nil },
		// Deliberately out of order: the confirmer must sort into Node's order.
		SupportedModels: []string{"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"},
	})
	wantModels := []string{"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"}
	wantDigest, err := keepercontract.DailySupportConfirmation("chain-1", operator, 1, 3, 199, wantModels)
	if err != nil {
		t.Fatalf("expected digest: %v", err)
	}

	for _, requested := range []SupportMaterial{
		{ModelID: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", ProfileVersion: "1", SupportMode: SupportModeDaily, Supported: true},
		{ModelID: "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a", ProfileVersion: "1", SupportMode: SupportModeDaily, Supported: true},
	} {
		if _, err := confirmer.ConfirmSupport(ctx, requested); err != nil {
			t.Fatalf("daily ConfirmSupport(%s@%s) error = %v", requested.ModelID, requested.ProfileVersion, err)
		}
	}

	// Both requests are the same (operator, epoch) confirmation, so the second
	// reuses the first signature rather than asking the signer again.
	if len(tx.requests) != 2 || len(signed) != 1 {
		t.Fatalf("tx requests = %d, signatures = %d, want 2 and 1", len(tx.requests), len(signed))
	}
	if signed[0] != wantDigest {
		t.Fatalf("signed %s, want the digest over every configured profile %s", signed[0], wantDigest)
	}
	for index, request := range tx.requests {
		var batch txclient.BatchConfirmModelSupportMessage
		if err := json.Unmarshal(request.Payload, &batch); err != nil {
			t.Fatalf("decode batch request %d: %v", index, err)
		}
		if len(batch.Confirmations) != 1 {
			t.Fatalf("confirmation %d carries %d operator confirmations, want 1", index, len(batch.Confirmations))
		}
		got := batch.Confirmations[0].SupportedModels
		if len(got) != len(wantModels) {
			t.Fatalf("confirmation %d supported_models = %#v, want %#v", index, got, wantModels)
		}
		for position, model := range got {
			if model.Hex() != wantModels[position] {
				t.Fatalf("confirmation %d supported_models = %#v, want %#v", index, got, wantModels)
			}
		}
		if want := "model-support-daily:" + operator + ":1"; request.TaskID != want {
			t.Fatalf("confirmation %d task id = %q, want %q", index, request.TaskID, want)
		}
	}
}

func TestTxSupportConfirmerRejectsDailySupportForUnconfiguredModel(t *testing.T) {
	ctx := context.Background()
	tx := &recordingTxClient{}
	signCalls := 0
	digestSigner := signer.DigestSignerFunc(func(context.Context, signer.DigestRequest) ([]byte, error) {
		signCalls++
		return []byte(strings.Repeat("s", 64)), nil
	})
	options := TxSupportConfirmerOptions{
		ChainID: "chain-1", OperatorAddress: "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc", Signer: digestSigner,
		ServiceKeyRef: "kms://service", ServiceAddress: "trueopen1service",
		ServiceIdentity: func(context.Context) (uint64, uint64, uint64, uint64, error) { return 3, 100, 1, 199, nil },
	}
	daily := SupportMaterial{ModelID: "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c", ProfileVersion: "1", SupportMode: SupportModeDaily, Supported: true}

	options.SupportedModels = []string{"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"}
	_, err := NewTxSupportConfirmer(tx, options).ConfirmSupport(ctx, daily)
	if err == nil || !strings.Contains(err.Error(), daily.ModelID) {
		t.Fatalf("unconfigured ConfirmSupport error = %v, want the model named", err)
	}

	options.SupportedModels = nil
	if _, err := NewTxSupportConfirmer(tx, options).ConfirmSupport(ctx, daily); err == nil {
		t.Fatal("ConfirmSupport without configured profiles error = nil")
	}

	if signCalls != 0 || len(tx.requests) != 0 {
		t.Fatalf("refused confirmation signed %d times or submitted %#v", signCalls, tx.requests)
	}
}

func TestTxSupportConfirmerRejectsRecoveryByte(t *testing.T) {
	ctx := context.Background()
	tx := &recordingTxClient{}
	digestSigner := signer.DigestSignerFunc(func(context.Context, signer.DigestRequest) ([]byte, error) {
		return make([]byte, 65), nil
	})
	confirmer := NewTxSupportConfirmer(tx, TxSupportConfirmerOptions{
		ChainID: "chain-1", OperatorAddress: "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc", Signer: digestSigner,
		ServiceKeyRef: "kms://service", ServiceAddress: "trueopen1service",
		ServiceIdentity: func(context.Context) (uint64, uint64, uint64, uint64, error) { return 3, 100, 1, 199, nil },
		SupportedModels: []string{"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"},
	})
	_, err := confirmer.ConfirmSupport(ctx, SupportMaterial{
		ModelID: "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a", ProfileVersion: "1", SupportMode: SupportModeDaily, Supported: true, EpochIndex: 7,
	})
	if err == nil || !strings.Contains(err.Error(), "invalid signature length") {
		t.Fatalf("ConfirmSupport error = %v, want strict 64-byte signature rejection", err)
	}
	if len(tx.requests) != 0 {
		t.Fatalf("invalid signature reached tx client: %#v", tx.requests)
	}
}

// cortexd builds the confirmer at boot, before the workload activates, so the
// tx client and service address must be read per confirmation. Capturing them
// at construction left daily renewal failing every tick for the life of the
// process. Inactive: an explicit refusal naming the missing route.
func TestTxSupportConfirmerResolvesTheWorkloadLazily(t *testing.T) {
	ctx := context.Background()
	var (
		active  txclient.Client
		address string
	)
	signedAs := ""
	digestSigner := signer.DigestSignerFunc(func(_ context.Context, req signer.DigestRequest) ([]byte, error) {
		signedAs = req.ExpectedSignerAddress
		return []byte(strings.Repeat("s", 64)), nil
	})
	confirmer := NewTxSupportConfirmer(nil, TxSupportConfirmerOptions{
		ChainID: "chain-1", OperatorAddress: "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc",
		Signer: digestSigner, ServiceKeyRef: "kms://service",
		ServiceIdentity: func(context.Context) (uint64, uint64, uint64, uint64, error) { return 3, 100, 1, 199, nil },
		FeeCap:          txclient.Coin{Amount: 25, Denom: "utrueopen"},
		SupportedModels: []string{"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"},
		Workload:        func() (txclient.Client, string) { return active, address },
		TxUnavailable:   func() string { return "" },
	})
	material := SupportMaterial{
		ModelID: "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a", ProfileVersion: "1",
		SupportMode: SupportModeDaily, Supported: true, EpochIndex: 7,
	}

	_, err := confirmer.ConfirmSupport(ctx, material)
	if err == nil || !strings.Contains(err.Error(), "no Builder relay is configured") ||
		!strings.Contains(err.Error(), "workload is not active") {
		t.Fatalf("inactive workload: err = %v, want an explicit no-relay / not-active refusal", err)
	}

	tx := &recordingTxClient{obs: txclient.Observation{Accepted: true, Status: txclient.LifecycleKeeperConfirmed, TxHash: "tx-support", IncludedHeight: 55}}
	active, address = tx, "trueopen1service"
	if _, err := confirmer.ConfirmSupport(ctx, material); err != nil {
		t.Fatalf("activated workload: ConfirmSupport error = %v", err)
	}
	if len(tx.requests) != 1 || tx.requests[0].GasPayer != "trueopen1service" || signedAs != "trueopen1service" {
		t.Fatalf("requests = %#v, signed as %q; want one submission paid and signed by the activated service address", tx.requests, signedAs)
	}
	var batch txclient.BatchConfirmModelSupportMessage
	if err := json.Unmarshal(tx.requests[0].Payload, &batch); err != nil || batch.SubmitterAddress != "trueopen1service" {
		t.Fatalf("batch = %#v, %v; want the activated service address as submitter", batch, err)
	}
}

// A signer that cannot build Cosmos transactions is named in the refusal.
func TestTxSupportConfirmerNamesTheMissingCosmosSigner(t *testing.T) {
	confirmer := NewTxSupportConfirmer(nil, TxSupportConfirmerOptions{
		Signer:        signer.DigestSignerFunc(func(context.Context, signer.DigestRequest) ([]byte, error) { return nil, nil }),
		Workload:      func() (txclient.Client, string) { return nil, "" },
		TxUnavailable: func() string { return "the configured signer cannot sign Cosmos transactions" },
	})
	_, err := confirmer.ConfirmSupport(context.Background(), SupportMaterial{SupportMode: SupportModeDaily, Supported: true})
	if err == nil || !strings.Contains(err.Error(), "cannot sign Cosmos transactions") {
		t.Fatalf("err = %v, want the missing Cosmos-capable signer named", err)
	}
}

func validAdapterRegistrationMaterial() RegistrationMaterial {
	return RegistrationMaterial{
		ManifestHash: "manifest-hash-1", SignedEnvelope: strings.Repeat("ab", 64), FeeDenom: "utrueopen",
		TreasuryDestination: "trueopen1treasury", FeeKind: FeeKindRegistration, FeeAmount: 100, GasLimit: 50,
		Message: txclient.LegacyRegisterModelProfileMessage{
			ModelID: "model-1", ProfileVersion: "profile-1", ManifestHash: strings.Repeat("ab", 32), TokenizerHash: strings.Repeat("bc", 32),
			RuntimeVersion: "runtime-v1", ResourceTier: "STANDARD", MinStake: 500000, ChallengeOpenWindowBlocks: 100,
			VerificationProfile: "verification-v1", PricingProfile: "pricing-v1", EpsilonParams: "epsilon-v1", TimeoutBootstrapProfile: "timeout-v1",
			SchemaHash: strings.Repeat("cd", 32), RegistrationFee: txclient.CoinMessage{Denom: "utrueopen", Amount: 100},
			RegistrantSignature: strings.Repeat("ab", 64), MetadataHash: strings.Repeat("de", 32),
		},
	}
}

type recordingTxClient struct {
	requests      []txclient.Request
	obs           txclient.Observation
	obsConfigured bool
	err           error
}

func (r *recordingTxClient) Submit(_ context.Context, req txclient.Request) (txclient.Observation, error) {
	r.requests = append(r.requests, txclient.Request{
		TaskID:          req.TaskID,
		Kind:            req.Kind,
		Payload:         append([]byte(nil), req.Payload...),
		GasPayer:        req.GasPayer,
		FeeCap:          req.FeeCap,
		FeeGrant:        req.FeeGrant,
		Memo:            req.Memo,
		AccountSequence: req.AccountSequence,
		DeadlineHeight:  req.DeadlineHeight,
		MaterialDigest:  req.MaterialDigest,
	})
	if r.err != nil {
		return txclient.Observation{}, r.err
	}
	if r.obsConfigured || r.obs.Accepted || r.obs.Rejected || r.obs.TxHash != "" || r.obs.RejectReason != "" {
		return r.obs, nil
	}
	return txclient.Observation{}, errors.New("recording txclient observation not configured")
}

// epochChain refuses a confirmation for another epoch than its current one, as Node does.
type epochChain struct {
	current uint64
	epochs  []uint64
	expiry  []uint64
}

func (e *epochChain) Submit(_ context.Context, req txclient.Request) (txclient.Observation, error) {
	var batch txclient.BatchConfirmModelSupportMessage
	if err := json.Unmarshal(req.Payload, &batch); err != nil {
		return txclient.Observation{}, err
	}
	epoch := uint64(batch.EpochIndex)
	e.epochs = append(e.epochs, epoch)
	e.expiry = append(e.expiry, uint64(batch.Confirmations[0].ExpiryHeight))
	if epoch != e.current {
		return txclient.Observation{Rejected: true, IncludedHeight: 55, RejectReason: fmt.Sprintf(
			"failed to execute message; message index: 0: epoch_index %d does not match current epoch %d: invalid support batch", epoch, e.current)}, nil
	}
	return txclient.Observation{Accepted: true, Status: txclient.LifecycleKeeperConfirmed, IncludedHeight: 55}, nil
}

// The node read is behind the chain and answers an epoch that has ended: the confirmation is
// signed again for the epoch the chain names, once, and never for an earlier one.
func TestDailySupportFollowsTheEpochTheChainNames(t *testing.T) {
	const model = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
	material := SupportMaterial{ModelID: model, ProfileVersion: "1", SupportMode: SupportModeDaily, Supported: true}
	options := func(expiry func(context.Context, uint64) (uint64, error)) TxSupportConfirmerOptions {
		return TxSupportConfirmerOptions{
			ChainID: "chain-1", OperatorAddress: "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc",
			Signer: signer.DigestSignerFunc(func(context.Context, signer.DigestRequest) ([]byte, error) {
				return []byte(strings.Repeat("s", 64)), nil
			}),
			ServiceKeyRef: "kms://service", ServiceAddress: "trueopen1service", GasPayer: "trueopen1service",
			ServiceIdentity: func(context.Context) (uint64, uint64, uint64, uint64, error) { return 3, 550, 5, 599, nil },
			EpochExpiry:     expiry, SupportedModels: []string{model},
		}
	}
	ends := func(_ context.Context, epoch uint64) (uint64, error) { return epoch*100 + 99, nil }

	for _, tc := range []struct {
		name    string
		current uint64
		expiry  func(context.Context, uint64) (uint64, error)
		epochs  []uint64
		fails   bool
	}{
		{"same epoch", 5, ends, []uint64{5}, false},
		{"node behind", 7, ends, []uint64{5, 7}, false},
		{"node far behind, or lying", 8, ends, []uint64{5}, true},
		{"node ahead", 4, ends, []uint64{5}, true},
		{"no expiry reader", 7, nil, []uint64{5}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := &epochChain{current: tc.current}
			_, err := NewTxSupportConfirmer(chain, options(tc.expiry)).ConfirmSupport(context.Background(), material)
			if (err != nil) != tc.fails {
				t.Fatalf("ConfirmSupport error = %v, want failure %v", err, tc.fails)
			}
			if !slices.Equal(chain.epochs, tc.epochs) {
				t.Fatalf("signed for epochs %v, want %v", chain.epochs, tc.epochs)
			}
			if last := len(chain.epochs) - 1; chain.expiry[last] != chain.epochs[last]*100+99 {
				t.Fatalf("expiry %v for epochs %v", chain.expiry, chain.epochs)
			}
		})
	}
}
