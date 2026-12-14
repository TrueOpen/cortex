package modelservice

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/modelmanifest"
	"github.com/TrueOpen/cortex/internal/nodewire"
)

func TestLocalServiceHTTPClientUsesConnectionPool(t *testing.T) {
	svc := NewLocalService("http://127.0.0.1:8000", "pool-default", 16, 5*time.Second, time.Second)
	transport, ok := svc.http.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("LocalService.http.Transport = %T, want *http.Transport", svc.http.Transport)
	}
	if transport.MaxIdleConnsPerHost < 128 || transport.MaxIdleConns < 256 || transport.IdleConnTimeout != DefaultEngineIdleConnTimeout {
		t.Fatalf("pool config = MaxIdleConns:%d MaxIdleConnsPerHost:%d IdleConnTimeout:%s, want >=256 / >=128 / %s",
			transport.MaxIdleConns, transport.MaxIdleConnsPerHost, transport.IdleConnTimeout, DefaultEngineIdleConnTimeout)
	}
	if DefaultEngineIdleConnTimeout != 4*time.Second {
		t.Fatalf("DefaultEngineIdleConnTimeout = %s, want 4s (< uvicorn 5s keep-alive)", DefaultEngineIdleConnTimeout)
	}
	svc.SetIdleConnTimeout(3500 * time.Millisecond)
	if transport.IdleConnTimeout != 3500*time.Millisecond {
		t.Fatalf("SetIdleConnTimeout(3.5s) = %s, want 3.5s", transport.IdleConnTimeout)
	}
	svc.SetIdleConnTimeout(0)
	if transport.IdleConnTimeout != DefaultEngineIdleConnTimeout {
		t.Fatalf("SetIdleConnTimeout(0) = %s, want reset to %s", transport.IdleConnTimeout, DefaultEngineIdleConnTimeout)
	}

	high := NewLocalService("http://127.0.0.1:8000", "pool-high", 128, 5*time.Second, time.Second)
	highTr := high.http.Transport.(*http.Transport)
	if highTr.MaxIdleConnsPerHost < 256 || highTr.MaxIdleConns < 256 {
		t.Fatalf("high-concurrency pool = MaxIdleConns:%d MaxIdleConnsPerHost:%d, want >=256",
			highTr.MaxIdleConns, highTr.MaxIdleConnsPerHost)
	}

	// Verify connection reuse across two waves of 32 concurrent requests: wave 2
	// must reuse idle connections from wave 1 rather than churning past Go's
	// default MaxIdleConnsPerHost=2.
	const concurrency = 32
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	pooled := NewLocalService(srv.URL, "pool-live", concurrency, 5*time.Second, 5*time.Second)
	runWave := func() {
		ready := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, concurrency)
		for i := 0; i < concurrency; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-ready
				var out map[string]string
				if err := pooled.getJSON(context.Background(), "/health", &out); err != nil {
					errs <- err
				}
			}()
		}
		close(ready)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("wave request failed: %v", err)
		}
	}

	runWave()
	afterWave1 := newConns.Load()
	for i := 0; i < 4; i++ {
		runWave()
	}
	afterWave5 := newConns.Load()
	// Across 5 waves * 32 requests = 160 total requests, a DefaultTransport pool
	// (MaxIdleConnsPerHost=2) churns >120 TCP connections, whereas the pooled
	// transport caps total TCP connections across all 5 waves to at most concurrency+2.
	if afterWave5 > concurrency+2 {
		t.Fatalf("TCP connections grew to %d across 5 waves of %d requests (wave1=%d); idle pool did not retain %d connections",
			afterWave5, concurrency, afterWave1, concurrency)
	}
}

type fixedTopKProfileResolver struct {
	snapshot chainclient.CurrentProfileSnapshot
}

func (r fixedTopKProfileResolver) ResolveLocalProfile(context.Context, string, string) (chainclient.CurrentProfileSnapshot, error) {
	return r.snapshot, nil
}

type fixedOutputDecodingSource struct {
	eos []uint32
}

func (s fixedOutputDecodingSource) OutputDecoding(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.OutputDecoding, error) {
	return modelmanifest.OutputDecoding{
		Decoder:             "HF_TOKENIZERS_V1",
		EOSTokenIDs:         s.eos,
		RenderSpecialTokens: true,
		StripTrailingEOS:    true,
	}, nil
}

func topKProfileSnapshot(modelID string, topK uint32) chainclient.CurrentProfileSnapshot {
	snap := chainclient.CurrentProfileSnapshot{
		ModelID:        modelID,
		ProfileVersion: chainclient.NewProfileVersion(1),
		ManifestHash:   bytes.Repeat([]byte{0xab}, 32),
		RuntimeClass:   "CAUSAL_LM_PREFILL_LOGPROBS_V1",
		RequiredTopK:   topK,
	}
	snap.VerificationProfile.IncludeGeneratedSpecialTokens = true
	m := &snap.VerificationProfile.Metrics
	m.ComparedTopK = topK
	m.CompareLogprobDiff = true
	m.CompareRankDelta = true
	m.CompareTopKJaccard = true
	m.CompareUnionJS = true
	snap.VerificationThresholds.PassMinFiniteCount = 1
	return snap
}

func buildChatSSEPayload(numTokens, topK int) ([]byte, string) {
	var sse bytes.Buffer
	var expectedText strings.Builder
	word := " token"
	wordBytes := []int{32, 116, 111, 107, 101, 110}
	for i := 0; i < numTokens; i++ {
		tokID := 1000 + i
		expectedText.WriteString(word)
		top := make([]chatRespTopLogprob, 0, topK)
		top = append(top, chatRespTopLogprob{Token: fmt.Sprintf("token_id:%d", tokID), Logprob: -0.123456})
		for k := 1; k < topK; k++ {
			top = append(top, chatRespTopLogprob{Token: fmt.Sprintf("token_id:%d", 50000+k), Logprob: -0.5 - float64(k)*0.25})
		}
		chunk := map[string]any{
			"id":      "chatcmpl-bench",
			"created": 1700000000,
			"model":   "Qwen/Qwen3-8B",
			"choices": []any{map[string]any{
				"index":     0,
				"delta":     map[string]any{"content": word},
				"token_ids": []int{tokID},
				"logprobs": map[string]any{
					"content": []any{map[string]any{
						"token":        fmt.Sprintf("token_id:%d", tokID),
						"logprob":      -0.123456,
						"bytes":        wordBytes,
						"top_logprobs": top,
					}},
				},
			}},
		}
		if i == 0 {
			chunk["prompt_token_ids"] = []int{11, 22, 33}
		}
		raw, _ := json.Marshal(chunk)
		sse.WriteString("data: ")
		sse.Write(raw)
		sse.WriteString("\n\n")
	}
	// Terminal EOS token (248046), stripped from delivered text, kept in token_ids/logprobs.
	eosTop := make([]chatRespTopLogprob, 0, topK)
	eosTop = append(eosTop, chatRespTopLogprob{Token: "token_id:248046", Logprob: -0.05})
	for k := 1; k < topK; k++ {
		eosTop = append(eosTop, chatRespTopLogprob{Token: fmt.Sprintf("token_id:%d", 50000+k), Logprob: -1.0 - float64(k)*0.25})
	}
	eosChunk := map[string]any{
		"id":      "chatcmpl-bench",
		"created": 1700000000,
		"model":   "Qwen/Qwen3-8B",
		"choices": []any{map[string]any{
			"index":         0,
			"delta":         map[string]any{"content": ""},
			"finish_reason": "stop",
			"token_ids":     []int{248046},
			"logprobs": map[string]any{
				"content": []any{map[string]any{
					"token":        "token_id:248046",
					"logprob":      -0.05,
					"bytes":        []int{60, 124, 105, 109, 95, 101, 110, 100, 124, 62},
					"top_logprobs": eosTop,
				}},
			},
		}},
	}
	rawEOS, _ := json.Marshal(eosChunk)
	sse.WriteString("data: ")
	sse.Write(rawEOS)
	sse.WriteString("\n\n")

	usageChunk := map[string]any{
		"id":      "chatcmpl-bench",
		"created": 1700000000,
		"model":   "Qwen/Qwen3-8B",
		"choices": []any{},
		"usage":   map[string]any{"prompt_tokens": 3, "completion_tokens": numTokens + 1, "total_tokens": numTokens + 4},
	}
	rawUsage, _ := json.Marshal(usageChunk)
	sse.WriteString("data: ")
	sse.Write(rawUsage)
	sse.WriteString("\n\ndata: [DONE]\n\n")
	return sse.Bytes(), expectedText.String()
}

func TestLocalServiceRequestsTopKFromChainProfileAndStripsLogprobsDownstream(t *testing.T) {
	// Ensure InferStreamFrame carries no logprob fields at the Go type boundary.
	ft := reflect.TypeOf(InferStreamFrame{})
	for i := 0; i < ft.NumField(); i++ {
		name := strings.ToLower(ft.Field(i).Name)
		if strings.Contains(name, "logprob") {
			t.Fatalf("InferStreamFrame still exposes logprob field %q to downstream observers", ft.Field(i).Name)
		}
	}

	for _, topK := range []int{5, 20} {
		t.Run(fmt.Sprintf("top_k_%d", topK), func(t *testing.T) {
			ssePayload, wantText := buildChatSSEPayload(8, topK)
			var seenTopLogprobs atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/models":
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"data":[{"id":"Qwen/Qwen3-8B"}]}`))
				case "/v1/chat/completions":
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Errorf("decode engine request: %v", err)
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					if body["logprobs"] != true {
						t.Errorf("engine request logprobs = %v, want true", body["logprobs"])
					}
					if gotK, ok := body["top_logprobs"].(float64); !ok || int(gotK) != topK {
						t.Errorf("engine request top_logprobs = %v, want %d", body["top_logprobs"], topK)
					} else {
						seenTopLogprobs.Store(int32(gotK))
					}
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write(ssePayload)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			modelID := testQwenModelID()
			svc := newBoundLocalService(srv.URL, "local-svc", 8, 5*time.Second, time.Second)
			svc.SetProfileResolver(fixedTopKProfileResolver{snapshot: topKProfileSnapshot(modelID, uint32(topK))})
			svc.SetOutputDecodingSource(fixedOutputDecodingSource{eos: []uint32{248046}})

			obs := &recordingObserver{}
			ctx := WithInferStreamObserver(context.Background(), obs)

			gen := &nodewire.GenerationContext{
				ModelID:            modelID,
				ProfileVersion:     1,
				TaskType:           2,
				OutputBudgetBucket: 1,
				Params: nodewire.GenerationParamsV1{
					SchemaVersion:     1,
					MaxOutputTokens:   32,
					MaxOutputDuration: 5000,
					DecodingParams: nodewire.DecodingParamsV1{
						SamplingEnabled:      true,
						TemperatureMilli:     700,
						TopPPPM:              950000,
						Seed:                 42,
						RepetitionPenaltyPPM: 1000000,
					},
				},
			}
			genDigest, err := gen.Digest()
			if err != nil {
				t.Fatal(err)
			}
			resp, err := svc.Infer(ctx, InferRequest{
				RequestID:              "strip-req",
				JobID:                  "strip-job",
				TaskID:                 "strip-task",
				ModelID:                modelID,
				ProfileVersion:         "1",
				Capability:             CapabilityLLMTextV1,
				Input:                  []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
				Generation:             gen,
				GenerationParamsDigest: genDigest[:],
			})
			if err != nil {
				t.Fatalf("Infer() error = %v", err)
			}
			if int(seenTopLogprobs.Load()) != topK {
				t.Fatalf("engine saw top_logprobs=%d, want %d", seenTopLogprobs.Load(), topK)
			}

			var streamed strings.Builder
			for _, f := range obs.frames {
				if strings.Contains(f.TextDelta, "logprobs") || strings.Contains(f.TextDelta, "token_id:") {
					t.Fatalf("downstream TextDelta leaked logprobs metadata: %q", f.TextDelta)
				}
				streamed.WriteString(f.TextDelta)
			}
			if streamed.String() != wantText {
				t.Fatalf("downstream streamed text = %q, want %q", streamed.String(), wantText)
			}

			outArt, err := svc.FetchArtifact(context.Background(), FetchArtifactRequest{Ref: resp.OutputRef})
			if err != nil {
				t.Fatal(err)
			}
			if string(outArt.Data) != wantText {
				t.Fatalf("committed output = %q, want %q", outArt.Data, wantText)
			}

			// Local verification evidence MUST still hold every token's own logprob + top-k list.
			pvArt, err := svc.FetchArtifact(context.Background(), FetchArtifactRequest{Ref: resp.PositionValuesRef})
			if err != nil {
				t.Fatal(err)
			}
			values, err := DecodePositionValuesArtifact(pvArt.Data)
			if err != nil {
				t.Fatal(err)
			}
			if len(values) != 9 { // 8 content tokens + 1 EOS token
				t.Fatalf("position values len = %d, want 9", len(values))
			}
			for pos, v := range values {
				if v.Missing || len(v.TopK) != topK {
					t.Fatalf("position %d value = %+v, want non-missing with %d top-k entries", pos, v, topK)
				}
			}

			upstreamPerTok := len(ssePayload) / 9
			downstreamPerTok := len(wantText) / 8
			t.Logf("top_k=%d: upstream SSE = %d B/tok, downstream stripped text = %d B/tok (saved %d B/tok)",
				topK, upstreamPerTok, downstreamPerTok, upstreamPerTok-downstreamPerTok)
		})
	}
}

type noopStreamObserver struct{}

func (noopStreamObserver) ObserveInferFrame(context.Context, InferStreamFrame) error { return nil }

func benchmarkChatStreamLogprobParseAndStrip(b *testing.B, topK int) {
	const numTokens = 128
	ssePayload, _ := buildChatSSEPayload(numTokens, topK)
	svc := NewLocalService("http://127.0.0.1:8000", "bench-svc", 16, time.Minute, time.Second)
	decoding := modelmanifest.OutputDecoding{
		Decoder:             "HF_TOKENIZERS_V1",
		EOSTokenIDs:         []uint32{248046},
		RenderSpecialTokens: true,
		StripTrailingEOS:    true,
	}
	profile := defaultQwenSingleSampleProfile(testQwenModelID(), "1", "Qwen/Qwen3-8B")
	profile.RequiredTopK = topK
	profile.Sampling.Logprobs = topK
	profile.Verification.ComparedTopK = topK
	profile.OutputDecoding = decoding

	ctx := WithInferStreamObserver(context.Background(), noopStreamObserver{})
	ident := inferStreamIdentity{requestID: "req", jobID: "job", taskID: "task", modelID: profile.ModelID}

	b.ReportAllocs()
	b.SetBytes(int64(len(ssePayload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var chatResp chatCompletionResponse
		if err := svc.reassembleChatStream(ctx, bytes.NewReader(ssePayload), &chatResp, ident, time.Time{}, decoding, nil); err != nil {
			b.Fatal(err)
		}
		projected, err := projectChatToCompletion(chatResp, decoding, nil)
		if err != nil {
			b.Fatal(err)
		}
		// Include local top-k PositionValue extraction so the benchmark covers the
		// full parse + extract verification commitment + strip downstream delta path.
		choice := projected.Choices[0]
		for pos, id := range choice.TokenIDs {
			if _, err := completionTopK(pos, uint32(id), choice.Logprobs.TopLogprobs[pos], topK); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(numTokens+1)/1000.0, "us/token")
	b.ReportMetric(float64(len(ssePayload))/float64(numTokens+1), "sse_B/token")
}

func BenchmarkChatStreamLogprobParseAndStrip_Top5(b *testing.B) {
	benchmarkChatStreamLogprobParseAndStrip(b, 5)
}

func BenchmarkChatStreamLogprobParseAndStrip_Top20(b *testing.B) {
	benchmarkChatStreamLogprobParseAndStrip(b, 20)
}

// TestLocalServiceRetriesOnceOnServerClosedIdleConnection reproduces the exact
// keep-alive race between Go's HTTP connection pool and uvicorn/vLLM closing an
// idle keep-alive socket right as the next inference POST reuses it:
//  1. When a reused connection is closed/reset by the server before a single
//     response byte is sent, LocalService.Infer transparently retries once on a
//     freshly dialed connection and succeeds with zero errors.
//  2. When a brand-new (non-reused) connection drops before responding, doPost
//     does NOT automatically replay the POST (preventing double execution of a
//     request the engine may already be running).
func TestLocalServiceRetriesOnceOnServerClosedIdleConnection(t *testing.T) {
	modelID := testQwenModelID()
	ssePayload, wantText := buildChatSSEPayload(4, 5)

	var postAttemptsOnConn1 atomic.Int32
	var totalInferPosts atomic.Int32
	var newConns atomic.Int32
	var connIDByRemote sync.Map

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"Qwen/Qwen3-8B"}]}`))
		case "/v1/chat/completions":
			totalInferPosts.Add(1)
			cid, _ := connIDByRemote.Load(r.RemoteAddr)
			if cid == int32(1) && postAttemptsOnConn1.Add(1) == 1 {
				// Simulate uvicorn closing the pooled keep-alive socket right as
				// the reused POST arrives, before sending any HTTP response byte.
				hj, ok := w.(http.Hijacker)
				if !ok {
					t.Error("ResponseWriter does not support Hijacker")
					return
				}
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write(ssePayload)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateNew {
			id := newConns.Add(1)
			connIDByRemote.Store(c.RemoteAddr().String(), id)
		}
	}
	srv.Start()
	defer srv.Close()

	svc := newBoundLocalService(srv.URL, "idle-retry-svc", 4, 5*time.Second, time.Second)
	svc.SetProfileResolver(fixedTopKProfileResolver{snapshot: topKProfileSnapshot(modelID, 5)})
	svc.SetOutputDecodingSource(fixedOutputDecodingSource{eos: []uint32{248046}})

	// Seed connection #1 into the idle keep-alive pool via /health.
	if svcErr, err := svc.checkVLLMHealth(context.Background()); err != nil || svcErr != nil {
		t.Fatalf("checkVLLMHealth() = (%v, %v), want nil", svcErr, err)
	}
	if newConns.Load() != 1 {
		t.Fatalf("newConns after /health = %d, want 1", newConns.Load())
	}

	gen := &nodewire.GenerationContext{
		ModelID:            modelID,
		ProfileVersion:     1,
		TaskType:           2,
		OutputBudgetBucket: 1,
		Params: nodewire.GenerationParamsV1{
			SchemaVersion:     1,
			MaxOutputTokens:   16,
			MaxOutputDuration: 5000,
			DecodingParams: nodewire.DecodingParamsV1{
				SamplingEnabled:      true,
				TemperatureMilli:     700,
				TopPPPM:              950000,
				Seed:                 7,
				RepetitionPenaltyPPM: 1000000,
			},
		},
	}
	genDigest, err := gen.Digest()
	if err != nil {
		t.Fatal(err)
	}

	// Next Infer reuses connection #1, hits the simulated server idle close
	// before response headers, retries once on fresh connection #2, and succeeds.
	resp, err := svc.Infer(context.Background(), InferRequest{
		RequestID:              "idle-retry-req",
		JobID:                  "idle-retry-job",
		TaskID:                 "idle-retry-task",
		ModelID:                modelID,
		ProfileVersion:         "1",
		Capability:             CapabilityLLMTextV1,
		Input:                  []byte(`{"messages":[{"role":"user","content":"ping"}]}`),
		Generation:             gen,
		GenerationParamsDigest: genDigest[:],
	})
	if err != nil {
		t.Fatalf("Infer() after server closed idle connection failed: %v (want automatic 1x fresh-conn retry)", err)
	}
	if postAttemptsOnConn1.Load() != 1 || totalInferPosts.Load() != 2 || newConns.Load() != 2 {
		t.Fatalf("conn1Drops=%d totalPosts=%d newConns=%d, want 1 / 2 / 2",
			postAttemptsOnConn1.Load(), totalInferPosts.Load(), newConns.Load())
	}
	outArt, err := svc.FetchArtifact(context.Background(), FetchArtifactRequest{Ref: resp.OutputRef})
	if err != nil || string(outArt.Data) != wantText {
		t.Fatalf("recovered Infer output = %q (err=%v), want %q", outArt.Data, err, wantText)
	}

	// Safety guard: a brand-new connection (reused == false) closing before
	// response headers must NOT be replayed automatically by doPost.
	var freshDrops atomic.Int32
	freshDropSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		freshDrops.Add(1)
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, hErr := hj.Hijack(); hErr == nil {
				_ = conn.Close()
			}
		}
	}))
	defer freshDropSrv.Close()

	freshSvc := NewLocalService(freshDropSrv.URL, "fresh-no-retry", 4, 5*time.Second, time.Second)
	var dummy map[string]any
	if err := freshSvc.post(context.Background(), "/v1/completions", map[string]any{"prompt": "hi"}, &dummy); err == nil {
		t.Fatal("fresh-connection pre-response close unexpectedly succeeded")
	}
	if freshDrops.Load() != 1 {
		t.Fatalf("fresh-connection POST attempts = %d, want 1 (must not retry non-reused connection)", freshDrops.Load())
	}
}

// reusedConnDropServer answers /health normally (so a test can seed one pooled
// connection) and drops every POST to dropPath without writing a response byte,
// after waiting delay. It counts those POSTs and the connections it accepted.
func reusedConnDropServer(t *testing.T, dropPath string, delay time.Duration) (srv *httptest.Server, posts, conns *atomic.Int32) {
	t.Helper()
	posts, conns = new(atomic.Int32), new(atomic.Int32)
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case dropPath:
			posts.Add(1)
			time.Sleep(delay)
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("ResponseWriter does not support Hijacker")
				return
			}
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, posts, conns
}

// A unary POST has no response bytes until the engine has finished computing,
// so a connection lost on a reused socket says nothing about whether the engine
// is working on the request. It must fail to the caller, never be resent.
func TestLocalServiceDoesNotRetryUnaryPostOnReusedConnectionClose(t *testing.T) {
	srv, posts, conns := reusedConnDropServer(t, "/v1/completions", 0)
	svc := NewLocalService(srv.URL, "unary-no-retry", 4, 5*time.Second, time.Second)
	if svcErr, err := svc.checkVLLMHealth(context.Background()); err != nil || svcErr != nil {
		t.Fatalf("checkVLLMHealth() = (%v, %v), want nil", svcErr, err)
	}
	var out map[string]any
	if err := svc.post(context.Background(), "/v1/completions", map[string]any{"prompt": "hi"}, &out); err == nil {
		t.Fatal("unary POST on a dropped reused connection unexpectedly succeeded")
	}
	if posts.Load() != 1 || conns.Load() != 1 {
		t.Fatalf("unary POSTs = %d on %d connections, want 1 on 1 (the request must reuse the pooled connection and must not be resent)", posts.Load(), conns.Load())
	}
}

// A streaming request that dies on a reused connection only after the engine
// held it for longer than staleIdleConnRetryWindow is not the keep-alive race:
// the engine had the request and may be generating. It must not be resent.
func TestLocalServiceDoesNotRetryStreamingPostFailingAfterTheRaceWindow(t *testing.T) {
	srv, posts, conns := reusedConnDropServer(t, "/v1/chat/completions", 4*staleIdleConnRetryWindow)
	svc := NewLocalService(srv.URL, "late-no-retry", 4, 5*time.Second, time.Second)
	if svcErr, err := svc.checkVLLMHealth(context.Background()); err != nil || svcErr != nil {
		t.Fatalf("checkVLLMHealth() = (%v, %v), want nil", svcErr, err)
	}
	resp, err := svc.doPost(context.Background(), "/v1/chat/completions", map[string]any{"stream": true}, postRetryStaleIdleConn)
	if err == nil {
		resp.Body.Close()
		t.Fatal("streaming POST dropped after the race window unexpectedly succeeded")
	}
	if posts.Load() != 1 || conns.Load() != 1 {
		t.Fatalf("streaming POSTs = %d on %d connections, want 1 on 1 (a late failure must not be resent)", posts.Load(), conns.Load())
	}
}

// The same drop inside the window, on the same reused connection, is resent
// exactly once -- and the resend failing too is final.
func TestLocalServiceRetriesStreamingPostOnceInsideTheRaceWindow(t *testing.T) {
	srv, posts, conns := reusedConnDropServer(t, "/v1/chat/completions", 0)
	svc := NewLocalService(srv.URL, "early-one-retry", 4, 5*time.Second, time.Second)
	if svcErr, err := svc.checkVLLMHealth(context.Background()); err != nil || svcErr != nil {
		t.Fatalf("checkVLLMHealth() = (%v, %v), want nil", svcErr, err)
	}
	resp, err := svc.doPost(context.Background(), "/v1/chat/completions", map[string]any{"stream": true}, postRetryStaleIdleConn)
	if err == nil {
		resp.Body.Close()
		t.Fatal("streaming POST against a server that always drops unexpectedly succeeded")
	}
	if posts.Load() != 2 || conns.Load() != 2 {
		t.Fatalf("streaming POSTs = %d on %d connections, want 2 on 2 (one resend on a fresh connection, then give up)", posts.Load(), conns.Load())
	}
}

func TestIsStaleReusedConnPostErrorConditions(t *testing.T) {
	eof := fmt.Errorf("Post \"http://x\": %w", io.EOF)
	cases := []struct {
		name            string
		err             error
		reused, gotByte bool
		since           time.Duration
		want            bool
	}{
		{"reused, no byte, immediate", eof, true, false, time.Millisecond, true},
		{"at the window", eof, true, false, staleIdleConnRetryWindow, true},
		{"past the window", eof, true, false, staleIdleConnRetryWindow + time.Millisecond, false},
		{"write time unknown", eof, true, false, -1, false},
		{"fresh connection", eof, false, false, time.Millisecond, false},
		{"response byte seen", eof, true, true, time.Millisecond, false},
		{"cancelled", context.Canceled, true, false, time.Millisecond, false},
		{"deadline", context.DeadlineExceeded, true, false, time.Millisecond, false},
		{"unrelated error", fmt.Errorf("tls: bad certificate"), true, false, time.Millisecond, false},
		{"nil", nil, true, false, time.Millisecond, false},
	}
	for _, c := range cases {
		if got := isStaleReusedConnPostError(c.err, c.reused, c.gotByte, c.since); got != c.want {
			t.Errorf("%s: isStaleReusedConnPostError = %v, want %v", c.name, got, c.want)
		}
	}
}
