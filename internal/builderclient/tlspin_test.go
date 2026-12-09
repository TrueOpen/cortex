package builderclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// The on-chain tls_pubkey_hash = sha256(certificate SubjectPublicKeyInfo DER), the
// same algorithm the nexus side uses.
func TestTLSPubkeyHashIsSHA256OfSubjectPublicKeyInfo(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	leaf := server.Certificate()
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if got, want := TLSPubkeyHash(leaf), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("TLSPubkeyHash = %s, want %s", got, want)
	}
}

// Dialling with the on-chain hash: a self-signed certificate connects, and what is
// checked is the public key rather than a CA chain.
func TestNexusHTTPClientConnectsWhenPubkeyHashMatches(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	client := newNexusHTTPClient(nil, nexusDataTimeout)
	ctx := WithTLSPubkeyHash(context.Background(), TLSPubkeyHash(server.Certificate()))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("pinned GET: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("status = %d, hits = %d", response.StatusCode, hits.Load())
	}
}

// A hash mismatch: disconnect right after the handshake, without sending the peer a
// single byte of the request.
func TestNexusHTTPClientRefusesPubkeyHashMismatchBeforeSendingAnything(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer server.Close()

	client := newNexusHTTPClient(nil, nexusDataTimeout)
	ctx := WithTLSPubkeyHash(context.Background(), strings.Repeat("ab", 32))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Do(request)
	if err == nil || !errors.Is(err, ErrTLSPubkeyMismatch) {
		t.Fatalf("err = %v, want ErrTLSPubkeyMismatch", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("server handled %d requests after a pin mismatch", hits.Load())
	}
}

// After one successful connection with the correct pin on the same client, a later
// request with a wrong pin or no pin must not reuse that keep-alive connection to
// bypass the check: the connection pool has to be split by pin. This is exactly what
// cross-implementation checking against a real nexus exposed.
func TestNexusHTTPClientDoesNotReuseAPinnedConnectionAcrossPins(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer server.Close()
	client := newNexusHTTPClient(nil, nexusDataTimeout)
	get := func(ctx context.Context) error {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		response.Body.Close()
		return nil
	}
	right := WithTLSPubkeyHash(context.Background(), TLSPubkeyHash(server.Certificate()))
	if err := get(right); err != nil {
		t.Fatalf("first pinned GET: %v", err)
	}
	if err := get(WithTLSPubkeyHash(context.Background(), strings.Repeat("ab", 32))); !errors.Is(err, ErrTLSPubkeyMismatch) {
		t.Fatalf("wrong pin after a pinned connection exists: err = %v, want ErrTLSPubkeyMismatch", err)
	}
	if err := get(context.Background()); err == nil {
		t.Fatal("no pin after a pinned connection exists must fall back to CA verification and fail")
	}
	if err := get(right); err != nil {
		t.Fatalf("correct pin still works afterwards: %v", err)
	}
}

// No on-chain hash: no downgrade, ordinary CA chain validation, and a self-signed
// certificate is refused.
func TestNexusHTTPClientWithoutPinKeepsCAVerification(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()

	client := newNexusHTTPClient(nil, nexusDataTimeout)
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(request); err == nil {
		t.Fatal("self-signed server must be refused without a pin")
	}
}

// A transport injected by the caller is left as it is (that is how the test's trusted
// root gets in) and is never overwritten.
func TestNexusHTTPClientKeepsInjectedTransportEvenWithPin(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer server.Close()

	client := newNexusHTTPClient(server.Client(), nexusDataTimeout)
	ctx := WithTLSPubkeyHash(context.Background(), strings.Repeat("ab", 32))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("injected transport must be kept: %v", err)
	}
	response.Body.Close()
}

func TestWithTLSPubkeyHashRejectsMalformedValues(t *testing.T) {
	for _, bad := range []string{"", "xyz", strings.Repeat("A", 64), strings.Repeat("0", 63)} {
		if _, ok := TLSPubkeyHashFromContext(WithTLSPubkeyHash(context.Background(), bad)); ok {
			t.Fatalf("%q must not be carried as a pin", bad)
		}
	}
	if got, ok := TLSPubkeyHashFromContext(WithTLSPubkeyHash(context.Background(), strings.Repeat("0a", 32))); !ok || got != strings.Repeat("0a", 32) {
		t.Fatalf("well-formed pin dropped: %q %v", got, ok)
	}
}

func TestPinnedTLSNegotiatesHTTP2AndReusesConnection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func() *http.Client
	}{
		{
			name: "nexusHTTPClient",
			build: func() *http.Client {
				return newNexusHTTPClient(nil, nexusDataTimeout)
			},
		},
		{
			name: "outputStreamHTTPClient",
			build: func() *http.Client {
				return newOutputHTTPClient(newNexusHTTPClient(nil, nexusDataTimeout)).(*http.Client)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				hits          atomic.Int32
				handshakes    atomic.Int32
				acceptedConns atomic.Int32
				missingH2ALPN atomic.Int32
				nonH2Requests atomic.Int32
			)

			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.ProtoMajor != 2 {
					nonH2Requests.Add(1)
				}
				_, _ = w.Write([]byte("ok"))
			}))
			srv.TLS = &tls.Config{
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					handshakes.Add(1)
					if !slices.Contains(hello.SupportedProtos, "h2") {
						missingH2ALPN.Add(1)
					}
					return nil, nil
				},
			}
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					acceptedConns.Add(1)
				}
			}
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()

			client := tc.build()
			t.Cleanup(client.CloseIdleConnections)
			matchingPin := WithTLSPubkeyHash(context.Background(), TLSPubkeyHash(srv.Certificate()))

			doRequest := func(ctx context.Context) (*http.Response, error) {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/healthz", nil)
				if err != nil {
					return nil, err
				}
				resp, err := client.Do(req)
				if err != nil {
					return nil, err
				}
				_, readErr := io.Copy(io.Discard, resp.Body)
				closeErr := resp.Body.Close()
				if readErr != nil {
					return nil, readErr
				}
				if closeErr != nil {
					return nil, closeErr
				}
				return resp, nil
			}

			// Warm the pinned HTTP/2 connection with request 1 of 16, then multiplex
			// 11 concurrent requests and 4 sequential follow-up requests over the
			// single warm HTTP/2 TLS connection (16 total requests, 1 TLS handshake).
			firstResp, err := doRequest(matchingPin)
			if err != nil {
				t.Fatalf("initial pinned HTTP/2 request: %v", err)
			}
			if firstResp.ProtoMajor != 2 || firstResp.StatusCode != http.StatusOK {
				t.Fatalf("initial response proto=%s status=%d, want HTTP/2 200", firstResp.Proto, firstResp.StatusCode)
			}

			const concurrentReqs = 11
			errs := make(chan error, concurrentReqs)
			protos := make(chan int, concurrentReqs)
			var wg sync.WaitGroup
			for range concurrentReqs {
				wg.Go(func() {
					resp, err := doRequest(matchingPin)
					if err != nil {
						errs <- err
						return
					}
					protos <- resp.ProtoMajor
				})
			}
			wg.Wait()
			close(errs)
			close(protos)
			for err := range errs {
				t.Fatalf("concurrent pinned HTTP/2 request: %v", err)
			}
			for major := range protos {
				if major != 2 {
					t.Fatalf("concurrent response ProtoMajor = %d, want 2", major)
				}
			}

			const sequentialReqs = 4
			for i := range sequentialReqs {
				resp, err := doRequest(matchingPin)
				if err != nil {
					t.Fatalf("sequential pinned HTTP/2 request %d: %v", i, err)
				}
				if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
					t.Fatalf("sequential response %d proto=%s status=%d, want HTTP/2 200", i, resp.Proto, resp.StatusCode)
				}
			}

			const wantRequests = 1 + concurrentReqs + sequentialReqs
			if got := hits.Load(); got != wantRequests {
				t.Fatalf("server handled %d requests, want %d", got, wantRequests)
			}
			if got := missingH2ALPN.Load(); got != 0 {
				t.Fatalf("TLS ClientHello omitted h2 ALPN %d times", got)
			}
			if got := nonH2Requests.Load(); got != 0 {
				t.Fatalf("server observed %d non-HTTP/2 requests, want 0", got)
			}
			if got := handshakes.Load(); got != 1 {
				t.Fatalf("TLS handshakes across %d pinned HTTP/2 requests = %d, want 1", wantRequests, got)
			}
			if got := acceptedConns.Load(); got != 1 {
				t.Fatalf("accepted server connections = %d, want 1", got)
			}

			// A mismatched pin must be rejected immediately during VerifyPeerCertificate
			// without reusing the warm HTTP/2 connection or delivering a single HTTP byte.
			mismatchedPin := WithTLSPubkeyHash(context.Background(), strings.Repeat("ab", 32))
			if _, err := doRequest(mismatchedPin); err == nil || !errors.Is(err, ErrTLSPubkeyMismatch) {
				t.Fatalf("mismatched pin err = %v, want ErrTLSPubkeyMismatch", err)
			}
			if got := hits.Load(); got != wantRequests {
				t.Fatalf("server handled %d requests after mismatched pin, want %d (0 new)", got, wantRequests)
			}
		})
	}
}
