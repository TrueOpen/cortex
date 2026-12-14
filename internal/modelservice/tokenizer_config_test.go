package modelservice

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/modelmanifest"
)

// testdata/qwen3.5-9b.tokenizer.trimmed.json and
// qwen3.5-9b.tokenizer_config.trimmed.json are RedHatAI/Qwen3.5-9B-FP8-dynamic's
// tokenizer.json (sha256 5f9e4d49...cb42) and tokenizer_config.json (sha256
// 316230d6...4ac8). The tokenizer.json keeps its added_tokens (ids
// 248044-248069), normalizer, pre_tokenizer, post_processor and decoder whole,
// with model.vocab cut to the 256 byte pieces plus "Hello" (9419) and
// "Ġworld" (1814) and merges dropped. The tokenizer_config.json keeps its
// added_tokens_decoder whole (33 entries) and drops the chat template. Seven
// of those entries, the audio tokens 248070-248076, are in no tokenizer.json
// list at all.
func qwen35TrimmedFiles(t *testing.T) (tokenizer, config []byte) {
	t.Helper()
	tokenizer, err := os.ReadFile("testdata/qwen3.5-9b.tokenizer.trimmed.json")
	if err != nil {
		t.Fatal(err)
	}
	config, err = os.ReadFile("testdata/qwen3.5-9b.tokenizer_config.trimmed.json")
	if err != nil {
		t.Fatal(err)
	}
	return tokenizer, config
}

const (
	qwen35Hello      = 9419
	qwen35SpaceWorld = 1814
	qwen35ImEnd      = 248046
)

// The seven audio tokens, written out from the repository's
// tokenizer_config.json.
var qwen35AudioTokens = map[int]string{
	248070: "<|audio_start|>",
	248071: "<|audio_end|>",
	248072: "<tts_pad>",
	248073: "<tts_text_bos>",
	248074: "<tts_text_eod>",
	248075: "<tts_text_bos_single>",
	248076: "<|audio_pad|>",
}

// tokenizer_config.json's added_tokens_decoder is merged as transformers (and
// the billing spec loader in wire) merges it: the seven ids only it lists
// gain their content and are special; ids tokenizer.json defines keep their
// bytes.
func TestTokenizerConfigAddedTokensAreMerged(t *testing.T) {
	tokenizer, config := qwen35TrimmedFiles(t)
	alone, err := ParseTokenizerVocabulary(tokenizer)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := ParseTokenizerVocabularyWithConfig(tokenizer, config)
	if err != nil {
		t.Fatal(err)
	}
	for id, content := range qwen35AudioTokens {
		if alone.Known(id) {
			t.Errorf("tokenizer.json alone defines %d", id)
		}
		if got := merged.Bytes(id); !merged.Known(id) || string(got) != content || !merged.IsSpecial(id) {
			t.Errorf("merged %d = %q (known %v, special %v), want special %q", id, got, merged.Known(id), merged.IsSpecial(id), content)
		}
	}
	for id, want := range map[int]string{qwen35Hello: "Hello", qwen35SpaceWorld: " world", qwen35ImEnd: "<|im_end|>", 248044: "<|endoftext|>"} {
		if got := merged.Bytes(id); string(got) != want || !bytes.Equal(got, alone.Bytes(id)) {
			t.Errorf("merged %d = %q, alone %q, want %q", id, got, alone.Bytes(id), want)
		}
	}
	if got := string(merged.Decode([]int{qwen35Hello, 248070, qwen35SpaceWorld, 248071})); got != "Hello<|audio_start|> world<|audio_end|>" {
		t.Fatalf("Decode = %q", got)
	}

	// An entry for an id tokenizer.json defines keeps tokenizer.json's bytes;
	// its special flag is added (the union).
	conflict := []byte(`{"added_tokens_decoder": {"9419": {"content": "XXX", "special": true}, "248046": {"content": "<|other|>", "special": false}}}`)
	v, err := ParseTokenizerVocabularyWithConfig(tokenizer, conflict)
	if err != nil {
		t.Fatal(err)
	}
	if string(v.Bytes(qwen35Hello)) != "Hello" || !v.IsSpecial(qwen35Hello) {
		t.Fatalf("9419 = %q special %v; want tokenizer.json's Hello, special from the config", v.Bytes(qwen35Hello), v.IsSpecial(qwen35Hello))
	}
	if string(v.Bytes(qwen35ImEnd)) != "<|im_end|>" || !v.IsSpecial(qwen35ImEnd) {
		t.Fatalf("248046 = %q special %v; want tokenizer.json's <|im_end|>, still special", v.Bytes(qwen35ImEnd), v.IsSpecial(qwen35ImEnd))
	}

	for name, bad := range map[string]string{
		"not json":     `{`,
		"non-id key":   `{"added_tokens_decoder": {"x": {"content": "a"}}}`,
		"id too large": `{"added_tokens_decoder": {"4194304": {"content": "a"}}}`,
	} {
		if _, err := ParseTokenizerVocabularyWithConfig(tokenizer, []byte(bad)); err == nil {
			t.Errorf("config %s was accepted", name)
		}
	}
}

// qwen35Decode is the engine's decode for the Qwen3.5-9B generations below,
// written out by hand: transformers registers the config-only audio tokens,
// so its decode renders them.
func qwen35Decode(ids []int) string {
	text := map[int]string{qwen35Hello: "Hello", qwen35SpaceWorld: " world"}
	for id, content := range qwen35AudioTokens {
		text[id] = content
	}
	var out strings.Builder
	for _, id := range ids {
		out.WriteString(text[id])
	}
	return out.String()
}

// The unregistered Qwen3.5-9B generating one of its audio tokens. With
// tokenizer_config.json merged the vocabulary knows it and the output is the
// engine's decode. With tokenizer.json alone the id is unknown, and the whole
// output is built from the engine's per-token bytes rather than from the
// vocabulary with the token left out (which was "Hello world", refused by
// the self-check).
func TestQwen35AudioTokenOutput(t *testing.T) {
	tokenizer, config := qwen35TrimmedFiles(t)
	tokens := []genToken{{qwen35Hello, []byte("Hello")}, {248070, []byte("<|audio_start|>")}, {qwen35SpaceWorld, []byte(" world")}}
	const want = "Hello<|audio_start|> world"
	for _, test := range []struct {
		name  string
		files modelmanifest.TokenizerFiles
	}{
		{"tokenizer_config.json merged", modelmanifest.TokenizerFiles{JSON: tokenizer, Config: config}},
		{"tokenizer.json alone: per-token fallback", modelmanifest.TokenizerFiles{JSON: tokenizer}},
	} {
		for _, streamed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/streamed=%v", test.name, streamed), func(t *testing.T) {
				stub := &vocabStub{t: t, tokens: tokens, finish: "length", decode: qwen35Decode}
				files := test.files
				output, deltas, err := inferWith(t, stub, inferOptions{streamed: streamed, files: &files})
				if err != nil {
					t.Fatalf("Infer(): %v", err)
				}
				if string(output) != want {
					t.Fatalf("committed output = %q, want %q", output, want)
				}
				if streamed {
					checkFramesAreTheOutput(t, deltas, output)
				}
			})
		}
	}
}

// A committed id the loaded vocabulary does not define sends the whole output
// down the per-token path -- not that one token, and never as nothing -- and
// is counted. Here the engine renders the split " 函数" correctly, so the
// per-token output is also its decode.
func TestUnknownIDFallsBackForTheWholeOutput(t *testing.T) {
	const unknown = 151000 // no token in the trimmed Qwen3-8B vocabulary
	tokens := []genToken{
		{qwenSUM, []byte("SUM")}, {qwenIFS, []byte("IFS")}, {unknown, []byte("<|x|>")},
		{qwenSpaceHan, []byte(" 函")}, {qwenHanTail, []byte("数")}, {qwenImEnd, []byte("<|im_end|>")},
	}
	decode := func(ids []int) string {
		if len(ids) == 5 {
			return "SUMIFS<|x|> 函数"
		}
		return "unexpected decode"
	}
	for _, streamed := range []bool{false, true} {
		t.Run(fmt.Sprintf("streamed=%v", streamed), func(t *testing.T) {
			stub := &vocabStub{t: t, tokens: tokens, finish: "stop", decode: decode}
			srv := stub.start()
			svc := chainBoundLocalService(srv.URL)
			svc.SetStreamInference(streamed)
			svc.SetDetokenizeCorroboration(true)
			svc.SetTokenizerSource(tokenizerFiles(modelmanifest.TokenizerFiles{JSON: qwen3TrimmedTokenizer(t)}))
			if status := svc.LoadProfileTokenizer(context.Background(), testProfileRef()); !status.OK() {
				t.Fatalf("tokenizer: %+v", status)
			}
			obs := &recordingObserver{}
			resp, err := svc.Infer(WithInferStreamObserver(context.Background(), obs), chatBoundWithLimit(t, InferRequest{
				RequestID: "unknown-id", ModelID: testQwenModelID(), Capability: CapabilityLLMTextV1,
				Input: []byte(`{"messages":[{"role":"user","content":"x"}]}`),
			}, uint64(len(tokens))))
			if err != nil {
				t.Fatalf("Infer(): %v", err)
			}
			output, err := svc.FetchArtifact(context.Background(), FetchArtifactRequest{Ref: resp.OutputRef, AllowEmpty: true})
			if err != nil {
				t.Fatal(err)
			}
			if string(output.Data) != "SUMIFS<|x|> 函数" {
				t.Fatalf("committed output = %q, want the per-token bytes of every token", output.Data)
			}
			if streamed {
				var deltas []string
				for _, frame := range obs.frames {
					deltas = append(deltas, frame.TextDelta)
				}
				checkFramesAreTheOutput(t, deltas, output.Data)
			}
			if n := svc.VocabularyUnknownIDFallbacks(); n != 1 {
				t.Fatalf("unknown-id fallbacks = %d, want 1", n)
			}
		})
	}
}

// When the text already delivered from the vocabulary is not a prefix of the
// per-token bytes (a character split across tokens before the unknown id,
// which per-token bytes mangle), the stream cannot switch: it stops
// delivering, and the per-token output fails its own decode check, as it
// would have without a vocabulary.
func TestUnknownIDAfterASplitCharacterStopsTheStream(t *testing.T) {
	const unknown = 151000
	tokens := []genToken{{qwenSpaceHan, []byte("")}, {qwenHanTail, []byte("�数")}, {unknown, []byte("<|x|>")}, {qwenSUM, []byte("SUM")}}
	stub := &vocabStub{t: t, tokens: tokens, finish: "length", decode: func([]int) string { return " 函数<|x|>SUM" }}
	files := modelmanifest.TokenizerFiles{JSON: qwen3TrimmedTokenizer(t)}
	_, deltas, err := inferWith(t, stub, inferOptions{streamed: true, files: &files, relaxed: true})
	if err == nil || !strings.Contains(err.Error(), "does not decode") || !strings.Contains(err.Error(), `"�数<|x|>SUM"`) {
		t.Fatalf("Infer() = %v; want the per-token output refused by the decode check", err)
	}
	if got := strings.Join(deltas, ""); got != " 函数" {
		t.Fatalf("delivered %q; want delivery to stop at the unknown id", got)
	}
}

// committedTextStream over a vocabulary with undefined ids: streamed text
// equals the committed output for every frame split -- the vocabulary decode
// when every committed id is defined, the per-token bytes of every committed
// token otherwise. Each id's per-token bytes here are the same complete text
// as its vocabulary bytes, so the switch always continues the delivered text.
func TestCommittedTextStreamFallsBackOnAnUnknownID(t *testing.T) {
	rng := rand.New(rand.NewSource(20261215))
	pieces := [][]byte{[]byte("a"), []byte(" "), []byte("数"), nil, []byte("<|im_end|>"), nil, []byte("🌍")}
	engine := []string{"a", " ", "数", "<u3>", "<|im_end|>", "<u5>", "🌍"}
	vocab := &TokenVocabulary{pieces: pieces}
	decoding := modelmanifest.OutputDecoding{EOSTokenIDs: []uint32{4}}
	sawFallback, sawVocab := false, false
	for round := range 3000 {
		n := rng.Intn(10)
		ids := make([]int, n)
		lp := &chatRespLogprobs{}
		for i := range ids {
			ids[i] = rng.Intn(len(pieces))
			lp.Content = append(lp.Content, chatRespLogprobContent{Token: fmt.Sprintf("token_id:%d", ids[i]), Bytes: tokenBytesAsInts([]byte(engine[ids[i]]))})
		}
		committed := ids
		if n > 0 && ids[n-1] == 4 {
			committed = ids[:n-1]
		}
		// Expected, from the tables above.
		unknown := false
		var want strings.Builder
		for _, id := range committed {
			unknown = unknown || pieces[id] == nil
			want.WriteString(engine[id])
		}
		if unknown {
			sawFallback = true
		} else {
			sawVocab = true
		}
		stream := committedTextStream{decoding: decoding, vocab: vocab}
		var got strings.Builder
		for seen := 0; seen < n; {
			seen = min(n, seen+1+rng.Intn(3))
			got.WriteString(stream.push(ids[:seen], &chatRespLogprobs{Content: lp.Content[:seen]}))
		}
		got.WriteString(stream.finish())
		output, err := decodeTokensFromLogprobs(ids, lp, decoding, vocab)
		if err != nil {
			t.Fatal(err)
		}
		if output != want.String() || got.String() != want.String() {
			t.Fatalf("round %d ids %v: committed %q, streamed %q, want %q", round, ids, output, got.String(), want.String())
		}
	}
	if !sawFallback || !sawVocab {
		t.Fatalf("the rounds did not cover both paths (fallback %v, vocabulary %v)", sawFallback, sawVocab)
	}
}

// A tokenizer_config.json that does not parse does not cost the profile its
// vocabulary: tokenizer.json alone is loaded, and the status says the config
// was not merged (an id only it lists then takes the per-token path).
func TestUnparseableTokenizerConfigLeavesTokenizerJSONAlone(t *testing.T) {
	tokenizer, _ := qwen35TrimmedFiles(t)
	svc := &LocalService{}
	svc.SetTokenizerSource(tokenizerFiles(modelmanifest.TokenizerFiles{JSON: tokenizer, Config: []byte(`{`)}))
	snapshot := liveLikeProfileSnapshotWithTopK(defaultTopK)(testQwenModelID(), "1")
	profile := localModelProfile{ModelID: testQwenModelID(), ProfileVersion: "1", chain: &snapshot}
	_, done := svc.startVocabularyLoad(context.Background(), profile)
	<-done
	vocab := svc.vocabularyFor(context.Background(), profile)
	if vocab == nil || string(vocab.Bytes(qwen35Hello)) != "Hello" || vocab.Known(248070) {
		t.Fatal("tokenizer.json alone was not loaded")
	}
	status := svc.ProfileTokenizerStatuses([]ProfileRef{testProfileRef()})[0]
	if !status.OK() || !strings.Contains(status.Reason, "tokenizer_config.json not merged") {
		t.Fatalf("status = %+v", status)
	}
}
