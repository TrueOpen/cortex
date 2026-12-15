package modelservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/modelmanifest"
)

// testdata/qwen3-8b.tokenizer.trimmed.json is Qwen/Qwen3-8B's tokenizer.json
// (sha256 aeb13307...2dae4, revision b968826d) with its added_tokens,
// normalizer, pre_tokenizer, post_processor and decoder sections kept whole
// and model.vocab cut to the 256 byte pieces plus the pieces these tests
// generate, under their real ids. merges are dropped; decoding never reads
// them.
func qwen3TrimmedTokenizer(t *testing.T) []byte {
	t.Helper()
	body, err := os.ReadFile("testdata/qwen3-8b.tokenizer.trimmed.json")
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// Real Qwen3-8B ids, and the raw bytes each piece stands for, written out by
// hand from the GPT-2 byte table rather than computed by the code under test.
const (
	qwenSUM       = 27377  // "SUM"
	qwenIFS       = 81677  // "IFS"
	qwenSpaceHan  = 65727  // "Ġåĩ"  = " " E5 87, the first two bytes of 函
	qwenHanTail   = 29941  // "½æķ°" = BD, then E6 95 B0 (数)
	qwenHanHead   = 12585  // "åĩ"   = E5 87
	qwenSpaceEmoj = 11162  // "ĠðŁ"  = " " F0 9F
	qwenEmojiHead = 123815 // "ðŁĮ"  = F0 9F 8C
	qwenEmojiTail = 235    // "į"    = 8D
	qwenEarth     = 145691 // "ðŁĮį" = F0 9F 8C 8D (🌍)
	qwenImEnd     = 151645 // <|im_end|>, special
	qwenThink     = 151667 // <think>, added, not special
)

var qwenRawBytes = map[int][]byte{
	qwenSUM:       []byte("SUM"),
	qwenIFS:       []byte("IFS"),
	qwenSpaceHan:  {0x20, 0xE5, 0x87},
	qwenHanTail:   {0xBD, 0xE6, 0x95, 0xB0},
	qwenHanHead:   {0xE5, 0x87},
	qwenSpaceEmoj: {0x20, 0xF0, 0x9F},
	qwenEmojiHead: {0xF0, 0x9F, 0x8C},
	qwenEmojiTail: {0x8D},
	qwenEarth:     {0xF0, 0x9F, 0x8C, 0x8D},
	qwenImEnd:     []byte("<|im_end|>"),
	qwenThink:     []byte("<think>"),
	220:           {0x20},
}

// hfDecode is the honest engine decode (HF tokenizers' decode with special
// tokens rendered and no cleanup): the ids' raw bytes concatenated and read
// with from_utf8_lossy, whose maximal-subpart replacement CanonicalUTF8
// reproduces (TestCanonicalUTF8).
func hfDecode(ids []int) string {
	var raw []byte
	for _, id := range ids {
		raw = append(raw, qwenRawBytes[id]...)
	}
	return string(CanonicalUTF8(raw))
}

func TestQwen3TokenizerVocabularyBytes(t *testing.T) {
	vocab, err := ParseTokenizerVocabulary(qwen3TrimmedTokenizer(t))
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range qwenRawBytes {
		if got := vocab.Bytes(id); !bytes.Equal(got, want) {
			t.Errorf("Bytes(%d) = % x, want % x", id, got, want)
		}
	}
	// Every byte value has a single-byte piece among ids 0..255.
	seen := map[byte]bool{}
	for id := range 256 {
		if got := vocab.Bytes(id); len(got) == 1 {
			seen[got[0]] = true
		}
	}
	if len(seen) != 256 {
		t.Fatalf("single-byte pieces cover %d byte values, want 256", len(seen))
	}
	if got := vocab.Bytes(5_000_000); got != nil {
		t.Fatalf("an id beyond the vocabulary contributed % x", got)
	}
	if got := vocab.Bytes(151000); got != nil {
		t.Fatalf("an id the tokenizer has no token for contributed % x", got)
	}
	for _, test := range []struct {
		ids  []int
		want string
	}{
		{[]int{qwenSUM, qwenIFS, qwenSpaceHan, qwenHanTail}, "SUMIFS 函数"},
		{[]int{qwenSUM, qwenIFS, qwenSpaceHan}, "SUMIFS �"},
		{[]int{qwenSpaceEmoj, qwenEmojiHead, qwenEmojiTail}, " �\U0001F30D"},
		{[]int{qwenThink, qwenEarth, qwenImEnd}, "<think>\U0001F30D<|im_end|>"},
	} {
		if got := string(vocab.Decode(test.ids)); got != test.want || got != hfDecode(test.ids) {
			t.Errorf("Decode(%v) = %q, want %q (hfDecode %q)", test.ids, got, test.want, hfDecode(test.ids))
		}
	}
}

// A SentencePiece byte-fallback vocabulary decoded by Replace/ByteFallback/
// Fuse: "▁" is a space, "<0xHH>" one byte, added tokens their content with
// "▁" as a space only when they are not special.
func TestParseTokenizerVocabularySentencePiece(t *testing.T) {
	body := []byte(`{
	  "added_tokens": [
	    {"id": 4, "content": "<eos>", "special": true},
	    {"id": 5, "content": "▁▁code", "special": false},
	    {"id": 6, "content": "<▁raw>", "special": true}
	  ],
	  "decoder": {"type": "Sequence", "decoders": [
	    {"type": "Replace", "pattern": {"String": "▁"}, "content": " "},
	    {"type": "ByteFallback"}, {"type": "Fuse"}]},
	  "model": {"type": "BPE", "byte_fallback": true, "vocab": {"▁Hello": 0, "<0xE5>": 1, "<0x87>": 2, "world": 3}}
	}`)
	vocab, err := ParseTokenizerVocabulary(body)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[int][]byte{0: []byte(" Hello"), 1: {0xE5}, 2: {0x87}, 3: []byte("world"), 4: []byte("<eos>"), 5: []byte("  code"), 6: []byte("<▁raw>")} {
		if got := vocab.Bytes(id); !bytes.Equal(got, want) {
			t.Errorf("Bytes(%d) = %q, want %q", id, got, want)
		}
	}
	if got := string(vocab.Decode([]int{0, 5, 1, 2})); got != " Hello  code�" {
		t.Fatalf("Decode = %q", got)
	}
}

// Decoders whose output is not the concatenation of the pieces are refused, so
// the caller keeps the engine's per-token bytes rather than committing bytes
// the decode corroboration would then reject.
func TestParseTokenizerVocabularyRefusesUnsupportedDecoders(t *testing.T) {
	vocab := `"model": {"type": "BPE", "vocab": {"a": 0}}`
	for name, body := range map[string]string{
		"strip after fuse (Llama, Mistral)": `{"decoder": {"type": "Sequence", "decoders": [{"type": "Replace", "pattern": {"String": "▁"}, "content": " "}, {"type": "ByteFallback"}, {"type": "Fuse"}, {"type": "Strip", "content": " ", "start": 1, "stop": 0}]}, ` + vocab + `}`,
		"metaspace":                         `{"decoder": {"type": "Metaspace", "replacement": "▁"}, ` + vocab + `}`,
		"wordpiece":                         `{"decoder": {"type": "WordPiece"}, ` + vocab + `}`,
		"no decoder":                        `{` + vocab + `}`,
		"null decoder":                      `{"decoder": null, ` + vocab + `}`,
		"unigram list vocab":                `{"decoder": {"type": "ByteLevel"}, "model": {"type": "Unigram", "vocab": [["a", -1.0]]}}`,
		"id beyond bound":                   `{"decoder": {"type": "ByteLevel"}, "model": {"type": "BPE", "vocab": {"a": 4194304}}}`,
		"not json":                          `{`,
	} {
		if _, err := ParseTokenizerVocabulary([]byte(body)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// The comparison both the Worker and the Verifier run: equal up to the
// truncation tail, any other difference a mismatch.
func TestCommittedOutputMatchesDecode(t *testing.T) {
	for _, test := range []struct {
		name            string
		decoded, output string
		want            bool
	}{
		{"identical", "SUMIFS 函数", "SUMIFS 函数", true},
		{"both empty", "", "", true},
		{"tail as U+FFFD vs withheld", "SUMIFS�", "SUMIFS", true},
		{"tail as U+FFFD vs dangling bytes", "SUMIFS �", "SUMIFS \xE5\x87", true},
		{"tail withheld vs U+FFFD", "SUMIFS", "SUMIFS�", true},
		{"vLLM per-token rendering of a split character", "SUMIFS 函数", "SUMIFS�数", false},
		{"dropped space before the tail", "SUMIFS �", "SUMIFS", false},
		{"another last character", "SUMIFS �", "SUMIFS 函", false},
		{"extra text after the tail", "SUMIFS �", "SUMIFS �x", false},
		{"two tails are not one", "ab��", "ab", false},
		{"tampered middle", "hello world", "hello World", false},
		{"output over an empty decode", "", "x", false},
	} {
		if got := CommittedOutputMatchesDecode([]byte(test.decoded), []byte(test.output)); got != test.want {
			t.Errorf("%s: CommittedOutputMatchesDecode(%q, %q) = %v, want %v", test.name, test.decoded, test.output, got, test.want)
		}
	}
}

type tokenizerSourceFunc func(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.TokenizerFiles, error)

func (f tokenizerSourceFunc) TokenizerFiles(ctx context.Context, profile chainclient.CurrentProfileSnapshot) (modelmanifest.TokenizerFiles, error) {
	return f(ctx, profile)
}

// tokenizerFiles is a source that always answers files.
func tokenizerFiles(files modelmanifest.TokenizerFiles) TokenizerSource {
	return tokenizerSourceFunc(func(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.TokenizerFiles, error) {
		return files, nil
	})
}

// testProfileRef is the profile chainBoundLocalService resolves.
func testProfileRef() ProfileRef { return ProfileRef{ModelID: testQwenModelID(), ProfileVersion: "1"} }

// vocabStub is a vLLM serving one chat generation -- unary or as SSE, one
// token per frame -- whose logprob bytes are whatever the test gives (vLLM
// 0.31's per-token rendering), plus /tokenize and /detokenize for the
// corroboration: the calibration probe round-trips byte-exactly and every
// other decode is decode().
type vocabStub struct {
	t      *testing.T
	tokens []genToken
	finish string
	decode func(ids []int) string
}

func (s *vocabStub) start() *httptest.Server {
	s.t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]any{{"id": "Qwen/Qwen3-8B", "object": "model"}}})
		case "/v1/chat/completions":
			var req struct {
				Stream bool `json:"stream"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if !req.Stream {
				resp := chatGeneration(s.tokens, s.finish)
				resp.Choices[0].Logprobs = chatFullTopK(resp.Choices[0].Logprobs)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(resp)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			for _, chunk := range chatChunksFullTopK(chatGenerationChunks(s.tokens, s.finish)) {
				frame, _ := json.Marshal(chunk)
				fmt.Fprintf(w, "data: %s\n\n", frame)
			}
			fmt.Fprint(w, "data: [DONE]\n\n")
		case "/tokenize":
			var req struct {
				Prompt string `json:"prompt"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			ids := make([]int, len(req.Prompt))
			for i := 0; i < len(req.Prompt); i++ {
				ids[i] = detokenizeMarkerBase + int(req.Prompt[i])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tokens": ids})
		case "/detokenize":
			var req struct {
				Tokens []int `json:"tokens"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Tokens) == 0 {
				http.Error(w, "bad detokenize request", http.StatusBadRequest)
				return
			}
			if req.Tokens[0] >= detokenizeMarkerBase {
				raw := make([]byte, len(req.Tokens))
				for i, id := range req.Tokens {
					raw[i] = byte(id - detokenizeMarkerBase)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"prompt": string(raw)})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"prompt": s.decode(req.Tokens)})
		default:
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
		}
	}))
	s.t.Cleanup(srv.Close)
	return srv
}

// inferWithVocabulary runs one corroborated chat Infer over stub, with the
// trimmed Qwen3 tokenizer installed (and loaded before the request) when
// withVocab, the self-check relaxed, and returns the committed output and the
// streamed text deltas.
func inferWithVocabulary(t *testing.T, stub *vocabStub, streamed, withVocab bool) ([]byte, []string, error) {
	t.Helper()
	var files *modelmanifest.TokenizerFiles
	if withVocab {
		files = &modelmanifest.TokenizerFiles{JSON: qwen3TrimmedTokenizer(t)}
	}
	return inferWith(t, stub, inferOptions{streamed: streamed, files: files, relaxed: true})
}

type inferOptions struct {
	streamed bool
	// files, when set, is the profile's tokenizer, loaded before the request.
	files *modelmanifest.TokenizerFiles
	// relaxed is model_management.relaxed_tail_selfcheck.
	relaxed bool
}

func inferWith(t *testing.T, stub *vocabStub, opts inferOptions) ([]byte, []string, error) {
	t.Helper()
	srv := stub.start()
	svc := chainBoundLocalService(srv.URL)
	svc.SetStreamInference(opts.streamed)
	svc.SetDetokenizeCorroboration(true)
	svc.SetRelaxedTailSelfCheck(opts.relaxed)
	if opts.files != nil {
		svc.SetTokenizerSource(tokenizerFiles(*opts.files))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if status := svc.LoadProfileTokenizer(ctx, testProfileRef()); !status.OK() {
			t.Fatalf("profile tokenizer did not load: %+v", status)
		}
	}
	obs := &recordingObserver{}
	ctx := WithInferStreamObserver(context.Background(), obs)
	resp, err := svc.Infer(ctx, chatBoundWithLimit(t, InferRequest{
		RequestID: "vocab", ModelID: testQwenModelID(), Capability: CapabilityLLMTextV1,
		Input: []byte(`{"messages":[{"role":"user","content":"SUMIFS 函数怎么用"}]}`),
	}, uint64(len(stub.tokens))))
	var deltas []string
	for _, frame := range obs.frames {
		if frame.TextDelta != "" {
			deltas = append(deltas, frame.TextDelta)
		}
	}
	if err != nil {
		return nil, deltas, err
	}
	output, err := svc.FetchArtifact(context.Background(), FetchArtifactRequest{Ref: resp.OutputRef, AllowEmpty: true})
	if err != nil {
		t.Fatal(err)
	}
	return output.Data, deltas, nil
}

func checkFramesAreTheOutput(t *testing.T, deltas []string, output []byte) {
	t.Helper()
	for _, delta := range deltas {
		if !utf8.ValidString(delta) {
			t.Fatalf("streamed delta %q is not UTF-8", delta)
		}
	}
	if got := strings.Join(deltas, ""); got != string(output) {
		t.Fatalf("concat(frames) = %q, committed output = %q", got, output)
	}
}

// Issue A on its real case. Qwen3 splits " 函数" as "Ġåĩ" + "½æķ°"; vLLM
// 0.31's per-token logprob bytes render them as "" and "�数", so the
// engine-bytes output was "SUMIFS�数" and the node's own decode corroboration
// (the tokenizer says "SUMIFS 函数") refused the honest generation. Built from
// the profile tokenizer's vocabulary, the committed output and the streamed
// frames are the decode, and the corroboration passes. Without a tokenizer
// the old path, and its refusal, are unchanged.
func TestChatOutputFromTheVocabularyPassesCorroboration(t *testing.T) {
	tokens := []genToken{
		{qwenSUM, []byte("SUM")}, {qwenIFS, []byte("IFS")},
		{qwenSpaceHan, []byte("")}, {qwenHanTail, []byte("�数")},
		{qwenImEnd, []byte("<|im_end|>")},
	}
	for _, streamed := range []bool{false, true} {
		t.Run(fmt.Sprintf("streamed=%v", streamed), func(t *testing.T) {
			stub := &vocabStub{t: t, tokens: tokens, finish: "stop", decode: hfDecode}
			output, deltas, err := inferWithVocabulary(t, stub, streamed, true)
			if err != nil {
				t.Fatalf("Infer() with the profile tokenizer: %v", err)
			}
			if string(output) != "SUMIFS 函数" {
				t.Fatalf("committed output = %q, want %q", output, "SUMIFS 函数")
			}
			if streamed {
				if len(deltas) == 0 {
					t.Fatal("no frames observed on the streamed path")
				}
				checkFramesAreTheOutput(t, deltas, output)
			}

			stub = &vocabStub{t: t, tokens: tokens, finish: "stop", decode: hfDecode}
			if _, _, err := inferWithVocabulary(t, stub, streamed, false); err == nil || !strings.Contains(err.Error(), "does not decode") {
				t.Fatalf("Infer() from per-token bytes = %v, want the corroboration refusal it always gave", err)
			}
		})
	}
}

// Issue B: a generation cut at max_output_tokens inside a character. The
// tokenizer decodes the partial character as U+FFFD. Built from the
// vocabulary the committed output is that decode exactly, and passes the
// Worker's self-check under either rule. Built from vLLM's per-token bytes
// (no tokenizer) the partial token arrives as "" and the output stops before
// it: that passes only the relaxed (D5 truncation-tail) rule, so with
// relaxed_tail_selfcheck off -- the default -- the Worker refuses it itself,
// exactly as a Verifier still on the pre-D5 rule would fault it.
func TestChatTruncatedMidCharacterPassesCorroboration(t *testing.T) {
	for _, test := range []struct {
		name      string
		tokens    []genToken
		withVocab bool
		relaxed   bool
		want      string // "" for a self-check refusal
	}{
		{"vocabulary, han cut after a space, strict", []genToken{{qwenSUM, []byte("SUM")}, {qwenIFS, []byte("IFS")}, {qwenSpaceHan, []byte("")}}, true, false, "SUMIFS �"},
		{"vocabulary, han cut after a space, relaxed", []genToken{{qwenSUM, []byte("SUM")}, {qwenIFS, []byte("IFS")}, {qwenSpaceHan, []byte("")}}, true, true, "SUMIFS �"},
		{"vocabulary, emoji cut after three bytes, strict", []genToken{{qwenSUM, []byte("SUM")}, {qwenEmojiHead, []byte("")}}, true, false, "SUM�"},
		{"per-token bytes, han cut, relaxed", []genToken{{qwenSUM, []byte("SUM")}, {qwenIFS, []byte("IFS")}, {qwenHanHead, []byte("")}}, false, true, "SUMIFS"},
		{"per-token bytes, emoji cut, relaxed", []genToken{{qwenSUM, []byte("SUM")}, {qwenEmojiHead, []byte("")}}, false, true, "SUM"},
		{"per-token bytes, han cut, strict", []genToken{{qwenSUM, []byte("SUM")}, {qwenIFS, []byte("IFS")}, {qwenHanHead, []byte("")}}, false, false, ""},
		{"per-token bytes, emoji cut, strict", []genToken{{qwenSUM, []byte("SUM")}, {qwenEmojiHead, []byte("")}}, false, false, ""},
	} {
		for _, streamed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/streamed=%v", test.name, streamed), func(t *testing.T) {
				stub := &vocabStub{t: t, tokens: test.tokens, finish: "length", decode: hfDecode}
				opts := inferOptions{streamed: streamed, relaxed: test.relaxed}
				if test.withVocab {
					opts.files = &modelmanifest.TokenizerFiles{JSON: qwen3TrimmedTokenizer(t)}
				}
				output, deltas, err := inferWith(t, stub, opts)
				if test.want == "" {
					if err == nil || !strings.Contains(err.Error(), "does not decode") {
						t.Fatalf("Infer() = %q, %v; want the strict self-check to refuse a withheld tail", output, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("Infer() of an honest truncated generation: %v", err)
				}
				if string(output) != test.want {
					t.Fatalf("committed output = %q, want %q", output, test.want)
				}
				if streamed {
					checkFramesAreTheOutput(t, deltas, output)
				}
			})
		}
	}
}

// relaxed_tail_selfcheck off makes the Worker's own check the rule every
// Verifier ran before D5: bytes.Equal(decode, CanonicalUTF8(output)). The
// verdicts below are that rule applied by hand, not computed: a Worker with
// the switch off publishes exactly what an old Verifier accepts. On, it runs
// the D5 rule, which the current Verifier (checkOutputDecodesFromTokens)
// applies whatever any Worker's switch says.
func TestRelaxedTailSelfCheckSwitch(t *testing.T) {
	ids := []int{qwenSUM, qwenIFS, qwenHanHead}
	for _, test := range []struct {
		name, decoded, output string
		preD5Verifier         bool // bytes.Equal(decoded, CanonicalUTF8(output)), by hand
		d5Rule                bool // equal up to one truncation tail, by hand
	}{
		{"identical", "SUMIFS 函数", "SUMIFS 函数", true, true},
		{"tail committed as U+FFFD", "SUMIFS�", "SUMIFS�", true, true},
		{"tail committed as its raw bytes", "SUMIFS�", "SUMIFS\xE5\x87", true, true},
		{"tail withheld", "SUMIFS�", "SUMIFS", false, true},
		{"tail withheld after a space", "SUMIFS �", "SUMIFS ", false, true},
		{"U+FFFD committed, decode withheld it", "SUMIFS", "SUMIFS�", false, true},
		{"another last character", "SUMIFS �", "SUMIFS 函", false, false},
		{"tampered middle", "SUMIFS 函数", "SUMIFs 函数", false, false},
	} {
		if got := CommittedOutputEqualsDecode([]byte(test.decoded), []byte(test.output)); got != test.preD5Verifier {
			t.Errorf("%s: CommittedOutputEqualsDecode = %v, the pre-D5 Verifier rule says %v", test.name, got, test.preD5Verifier)
		}
		if got := CommittedOutputMatchesDecode([]byte(test.decoded), []byte(test.output)); got != test.d5Rule {
			t.Errorf("%s: CommittedOutputMatchesDecode = %v, the D5 rule says %v", test.name, got, test.d5Rule)
		}
		for _, relaxed := range []bool{false, true} {
			stub := &vocabStub{t: t, decode: func([]int) string { return test.decoded }}
			srv := stub.start()
			svc := chainBoundLocalService(srv.URL)
			svc.SetDetokenizeCorroboration(true)
			svc.SetRelaxedTailSelfCheck(relaxed)
			ctx := context.Background()
			profile, err := svc.resolveLocalProfile(ctx, testQwenModelID(), "1")
			if err == nil {
				profile, err = svc.outputDecodingFor(ctx, profile)
			}
			if err != nil {
				t.Fatal(err)
			}
			want := test.preD5Verifier
			if relaxed {
				want = test.d5Rule
			}
			err = svc.corroborateOutputDecodes(ctx, profile, ids, []byte(test.output))
			if (err == nil) != want {
				t.Errorf("%s: relaxed=%v: self-check error = %v, want accepted=%v", test.name, relaxed, err, want)
			}
		}
	}
}

// The corroboration still refuses an engine whose decode disagrees with the
// committed output in content, including in the last character of a
// truncated generation.
func TestChatContentMismatchStillFailsCorroboration(t *testing.T) {
	full := []genToken{{qwenSUM, []byte("SUM")}, {qwenIFS, []byte("IFS")}, {qwenSpaceHan, []byte("")}, {qwenHanTail, []byte("�数")}, {qwenImEnd, []byte("<|im_end|>")}}
	cut := []genToken{{qwenSUM, []byte("SUM")}, {qwenIFS, []byte("IFS")}, {qwenSpaceHan, []byte("")}}
	for _, test := range []struct {
		name   string
		tokens []genToken
		finish string
		decode func([]int) string
	}{
		{"different text", full, "stop", func([]int) string { return "SUMIFS 函數" }},
		{"missing space", full, "stop", func([]int) string { return "SUMIFS函数" }},
		{"different last character of a cut", cut, "length", func([]int) string { return "SUMIFS 函" }},
		{"text after a cut", cut, "length", func([]int) string { return "SUMIFS �!" }},
	} {
		for _, streamed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/streamed=%v", test.name, streamed), func(t *testing.T) {
				stub := &vocabStub{t: t, tokens: test.tokens, finish: test.finish, decode: test.decode}
				if _, _, err := inferWithVocabulary(t, stub, streamed, true); err == nil || !strings.Contains(err.Error(), "does not decode") {
					t.Fatalf("Infer() = %v, want the corroboration refusal", err)
				}
			})
		}
	}
}

// committedTextStream with a vocabulary delivers, over any frame split, deltas
// that are each valid UTF-8 and concatenate to exactly vocab.Decode of the
// committed ids -- ill-formed sequences, characters split across tokens and
// frames, and an incomplete last character included.
func TestCommittedTextStreamMatchesTheVocabularyDecode(t *testing.T) {
	rng := rand.New(rand.NewSource(20261214))
	alphabet := [][]byte{
		[]byte("a"), []byte(" "), {0xE5}, {0x87}, {0xBD}, {0xE6, 0x95}, {0xB0}, {0xF0, 0x9F}, {0x8C}, {0x8D},
		{0xE0}, {0x80}, {0xED, 0xA0}, {0xC3}, {0xFF}, {0xF4, 0x90}, []byte("数"), []byte("<|im_end|>"),
	}
	vocab := &TokenVocabulary{pieces: alphabet}
	decoding := modelmanifest.OutputDecoding{EOSTokenIDs: []uint32{17}}
	for round := range 3000 {
		n := rng.Intn(12)
		ids := make([]int, n)
		for i := range ids {
			ids[i] = rng.Intn(len(alphabet))
		}
		lp := &chatRespLogprobs{}
		for _, id := range ids {
			lp.Content = append(lp.Content, chatRespLogprobContent{Token: fmt.Sprintf("token_id:%d", id)})
		}
		stream := committedTextStream{decoding: decoding, vocab: vocab}
		var got strings.Builder
		for seen := 0; seen < n; {
			seen = min(n, seen+1+rng.Intn(3))
			delta := stream.push(ids[:seen], &chatRespLogprobs{Content: lp.Content[:seen]})
			if !utf8.ValidString(delta) {
				t.Fatalf("round %d: delta %q is not UTF-8", round, delta)
			}
			got.WriteString(delta)
		}
		got.WriteString(stream.finish())
		committed, err := decodeTokensFromLogprobs(ids, lp, decoding, vocab)
		if err != nil {
			t.Fatal(err)
		}
		if got.String() != committed || committed != string(vocab.Decode(ids[:decoding.CommittedTokenCount(ids)])) {
			t.Fatalf("round %d ids %v: streamed %q, committed %q", round, ids, got.String(), committed)
		}
	}
}

// The request path never waits for a vocabulary: the first request on a
// profile starts its load in the background and is served from per-token
// bytes; later requests use the vocabulary once it is in. A load runs once
// per manifest however many callers ask, and a failure is kept for its
// retry window.
func TestVocabularyForNeverWaitsAndLoadsOnce(t *testing.T) {
	profile := localModelProfile{ModelID: testQwenModelID(), ProfileVersion: "1"}
	snapshot := liveLikeProfileSnapshotWithTopK(defaultTopK)(testQwenModelID(), "1")
	profile.chain = &snapshot
	ctx := context.Background()

	var calls atomic.Int32
	release := make(chan struct{})
	tokenizer := qwen3TrimmedTokenizer(t)
	svc := &LocalService{}
	svc.SetTokenizerSource(tokenizerSourceFunc(func(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.TokenizerFiles, error) {
		calls.Add(1)
		<-release
		return modelmanifest.TokenizerFiles{JSON: tokenizer}, nil
	}))
	started := time.Now()
	for range 5 {
		if vocab := svc.vocabularyFor(ctx, profile); vocab != nil {
			t.Fatal("a vocabulary before its load ended")
		}
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("vocabularyFor blocked for %v while the load was held", elapsed)
	}
	if status := svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0]; status.State != TokenizerLoading {
		t.Fatalf("status while loading = %+v", status)
	}
	_, done := svc.startVocabularyLoad(ctx, profile)
	close(release)
	<-done
	if vocab := svc.vocabularyFor(ctx, profile); vocab == nil || string(vocab.Bytes(qwenSUM)) != "SUM" {
		t.Fatal("vocabulary not served after its load")
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("tokenizer read %d times, want once", n)
	}
	if status := svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0]; !status.OK() || status.Tokens == 0 {
		t.Fatalf("status after the load = %+v", status)
	}
}

// Different profiles load in parallel: a load held for one manifest does not
// hold another's.
func TestVocabularyLoadsAreNotSerializedAcrossProfiles(t *testing.T) {
	ctx := context.Background()
	slow := liveLikeProfileSnapshotWithTopK(defaultTopK)(testQwenModelID(), "1")
	fast := slow
	fast.ManifestHash = append(chainclient.ProtoBytes32(nil), slow.ManifestHash...)
	fast.ManifestHash[0] ^= 0xFF
	release, entered := make(chan struct{}), make(chan struct{})
	defer close(release)
	tokenizer := qwen3TrimmedTokenizer(t)
	svc := &LocalService{}
	svc.SetTokenizerSource(tokenizerSourceFunc(func(_ context.Context, p chainclient.CurrentProfileSnapshot) (modelmanifest.TokenizerFiles, error) {
		if bytes.Equal(p.ManifestHash, slow.ManifestHash) {
			close(entered)
			<-release
		}
		return modelmanifest.TokenizerFiles{JSON: tokenizer}, nil
	}))
	svc.vocabularyFor(ctx, localModelProfile{ModelID: "slow", ProfileVersion: "1", chain: &slow})
	// The first load is inside its read before the second starts.
	<-entered
	_, done := svc.startVocabularyLoad(ctx, localModelProfile{ModelID: "fast", ProfileVersion: "1", chain: &fast})
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a second profile's load waited behind the first")
	}
	if svc.vocabularyFor(ctx, localModelProfile{ModelID: "fast", ProfileVersion: "1", chain: &fast}) == nil {
		t.Fatal("the second profile has no vocabulary")
	}
}

// Every failure falls back to nil without failing the task and is reported
// with its state. A transient one is retried after vocabularyRetry; a
// deterministic one backs off from vocabularyBackoffInitial, doubling to
// vocabularyBackoffMax.
func TestVocabularyFailuresAreReportedAndBackedOff(t *testing.T) {
	profile := localModelProfile{ModelID: testQwenModelID(), ProfileVersion: "1"}
	snapshot := liveLikeProfileSnapshotWithTopK(defaultTopK)(testQwenModelID(), "1")
	profile.chain = &snapshot
	ctx := context.Background()
	notObtained := fmt.Errorf("%w: sha256:00: hf hub cache /hub: no snapshot", modelmanifest.ErrTokenizerNotObtained)
	mismatch := fmt.Errorf("%w: %w: sha256:00: hf hub cache /hub: tokenizer.json hashes to sha256:11", modelmanifest.ErrTokenizerNotObtained, modelmanifest.ErrHashMismatch)
	for _, test := range []struct {
		name          string
		files         modelmanifest.TokenizerFiles
		err           error
		state         TokenizerState
		deterministic bool
	}{
		{"not obtained", modelmanifest.TokenizerFiles{}, notObtained, TokenizerMissing, false},
		{"hash mismatch", modelmanifest.TokenizerFiles{}, mismatch, TokenizerHashMismatch, true},
		{"none pinned", modelmanifest.TokenizerFiles{}, nil, TokenizerNotPinned, true},
		{"unsupported decoder", modelmanifest.TokenizerFiles{JSON: []byte(`{"decoder":{"type":"Metaspace"},"model":{"type":"BPE","vocab":{"a":0}}}`)}, nil, TokenizerUnsupported, true},
		{"not json", modelmanifest.TokenizerFiles{JSON: []byte(`{`)}, nil, TokenizerInvalid, true},
		{"manifest fetch failed", modelmanifest.TokenizerFiles{}, errors.New("manifest fetch failed"), TokenizerError, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			svc := &LocalService{}
			svc.SetTokenizerSource(tokenizerSourceFunc(func(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.TokenizerFiles, error) {
				calls.Add(1)
				return test.files, test.err
			}))
			wait := func() {
				_, done := svc.startVocabularyLoad(ctx, profile)
				<-done
			}
			wait()
			for range 3 {
				if vocab := svc.vocabularyFor(ctx, profile); vocab != nil {
					t.Fatal("a failed load yielded a vocabulary")
				}
				wait()
			}
			if n := calls.Load(); n != 1 {
				t.Fatalf("tokenizer read %d times within the retry window, want once", n)
			}
			status := svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0]
			if status.State != test.state || status.OK() || (test.state != TokenizerNotPinned && status.Reason == "") {
				t.Fatalf("status = %+v, want state %s with a reason", status, test.state)
			}
			// The first wait is one minute whichever kind of failure it was.
			if wait := time.Until(status.RetryAt); wait < 50*time.Second || wait > time.Minute {
				t.Fatalf("first retry in %v, want one minute", wait)
			}
			// Expire the window repeatedly: a deterministic failure doubles its
			// wait, 1, 2, 4 ... minutes, capped at an hour; a transient one
			// keeps the one-minute cadence.
			wantWaits := []time.Duration{2 * time.Minute, 4 * time.Minute, 8 * time.Minute}
			for i, want := range wantWaits {
				svc.vocabMu.Lock()
				svc.vocabularies[snapshot.ManifestHash.Hex()].retryAt = time.Now().Add(-time.Second)
				svc.vocabMu.Unlock()
				wait()
				if n := calls.Load(); n != int32(i+2) {
					t.Fatalf("tokenizer read %d times after the window, want %d", n, i+2)
				}
				if !test.deterministic {
					want = time.Minute
				}
				got := time.Until(svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0].RetryAt)
				if got < want-10*time.Second || got > want {
					t.Fatalf("retry %d in %v, want %v", i+2, got, want)
				}
			}
		})
	}
	if got := vocabularyBackoff(20); got != time.Hour {
		t.Fatalf("backoff after 20 failures = %v, want the one-hour cap", got)
	}
}

// Without a source or a chain profile there is nothing to load, and a
// profile nothing has resolved is reported pending.
func TestVocabularyWithoutSourceOrChainProfile(t *testing.T) {
	ctx := context.Background()
	svc := &LocalService{}
	snapshot := liveLikeProfileSnapshotWithTopK(defaultTopK)(testQwenModelID(), "1")
	profile := localModelProfile{ModelID: testQwenModelID(), ProfileVersion: "1", chain: &snapshot}
	if svc.vocabularyFor(ctx, profile) != nil {
		t.Fatal("vocabulary without a source")
	}
	if status := svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0]; status.State != TokenizerDisabled {
		t.Fatalf("status without a source = %+v", status)
	}
	svc.SetTokenizerSource(tokenizerFiles(modelmanifest.TokenizerFiles{JSON: qwen3TrimmedTokenizer(t)}))
	if status := svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0]; status.State != TokenizerPending {
		t.Fatalf("status of an unresolved profile = %+v", status)
	}
	if svc.vocabularyFor(ctx, localModelProfile{ModelID: testQwenModelID()}) != nil {
		t.Fatal("vocabulary on the dev path")
	}
}

// PreloadProfileTokenizers resolves each configured profile and loads its
// vocabulary without waiting, so the first request already has it.
func TestPreloadProfileTokenizersBeforeTheFirstRequest(t *testing.T) {
	tokens := []genToken{
		{qwenSUM, []byte("SUM")}, {qwenIFS, []byte("IFS")},
		{qwenSpaceHan, []byte("")}, {qwenHanTail, []byte("�数")},
		{qwenImEnd, []byte("<|im_end|>")},
	}
	stub := &vocabStub{t: t, tokens: tokens, finish: "stop", decode: hfDecode}
	srv := stub.start()
	svc := chainBoundLocalService(srv.URL)
	svc.SetDetokenizeCorroboration(true)
	svc.SetTokenizerSource(tokenizerFiles(modelmanifest.TokenizerFiles{JSON: qwen3TrimmedTokenizer(t)}))
	svc.PreloadProfileTokenizers(context.Background(), []ProfileRef{testProfileRef()})
	deadline := time.Now().Add(10 * time.Second)
	for !svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0].OK() {
		if time.Now().After(deadline) {
			t.Fatalf("preload did not finish: %+v", svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0])
		}
		time.Sleep(5 * time.Millisecond)
	}
	resp, err := svc.Infer(context.Background(), chatBoundWithLimit(t, InferRequest{
		RequestID: "preloaded", ModelID: testQwenModelID(), Capability: CapabilityLLMTextV1,
		Input: []byte(`{"messages":[{"role":"user","content":"SUMIFS 函数怎么用"}]}`),
	}, uint64(len(tokens))))
	if err != nil {
		t.Fatalf("first request after the preload: %v", err)
	}
	output, err := svc.FetchArtifact(context.Background(), FetchArtifactRequest{Ref: resp.OutputRef, AllowEmpty: true})
	if err != nil || string(output.Data) != "SUMIFS 函数" {
		t.Fatalf("first request output = %q, %v; want the vocabulary-built %q", output.Data, err, "SUMIFS 函数")
	}
}
