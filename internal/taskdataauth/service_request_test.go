package taskdataauth

import (
	"context"
	"errors"
	"testing"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
)

// A service request signed for one audience, method and body verifies there and nowhere else, and carries
// through the header encoding unchanged.
func TestServiceRequestRoundTrip(t *testing.T) {
	cfg, keys := newAuthTestConfig(t)
	auth, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	digest := builderclient.WorkerDataBodyDigest(builderclient.ServiceRequestWorkerInput, "aa", "aa")
	request, err := auth.SignServiceRequest(context.Background(), authTestBuilder, builderclient.ServiceRequestWorkerInput, digest)
	if err != nil {
		t.Fatal(err)
	}
	value, err := builderclient.EncodeServiceRequestAuth(request)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := builderclient.DecodeServiceRequestAuth(value)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(audience, method string, body codec.Hash, max uint64) error {
		_, err := VerifyServiceRequest(context.Background(), keys, authTestChainID, audience, method, body, decoded, max)
		return err
	}
	if err := verify(authTestBuilder, builderclient.ServiceRequestWorkerInput, digest, 100); err != nil {
		t.Fatalf("verify: %v", err)
	}
	other := builderclient.WorkerDataBodyDigest(builderclient.ServiceRequestWorkerInput, "bb", "bb")
	for name, err := range map[string]error{
		"another audience":   verify(authTestOperator, builderclient.ServiceRequestWorkerInput, digest, 100),
		"another method":     verify(authTestBuilder, builderclient.ServiceRequestWorkerLora, digest, 100),
		"another object":     verify(authTestBuilder, builderclient.ServiceRequestWorkerInput, other, 100),
		"expiry too far out": verify(authTestBuilder, builderclient.ServiceRequestWorkerInput, digest, 1),
	} {
		if !errors.Is(err, ErrServiceRequestRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	keys.served = decoded.ExpiresAtHeight + 1
	if err := verify(authTestBuilder, builderclient.ServiceRequestWorkerInput, digest, 100); !errors.Is(err, ErrServiceRequestRefused) {
		t.Fatalf("an expired request: %v", err)
	}
	keys.served = 100
	tampered := decoded
	tampered.Signature = append([]byte(nil), decoded.Signature...)
	tampered.Signature[0] ^= 1
	if _, err := VerifyServiceRequest(context.Background(), keys, authTestChainID, authTestBuilder, builderclient.ServiceRequestWorkerInput,
		digest, tampered, 100); !errors.Is(err, ErrServiceRequestRefused) {
		t.Fatalf("a tampered signature: %v", err)
	}
}
