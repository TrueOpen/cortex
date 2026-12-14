package modelservice

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/modelmanifest"
)

// committedTextStreamLegacy is the rule committedTextStream followed before:
// the most recent token is always held until the next one arrives (or the
// stream ends), whatever it is. It is kept here only as the reference the
// current rule is compared with.
type committedTextStreamLegacy struct {
	decoding modelmanifest.OutputDecoding
	next     int
	held     []byte
	heldID   int
	holding  bool
	pending  []byte
	broken   bool
}

func (c *committedTextStreamLegacy) push(tokenIDs []int, lp *chatRespLogprobs) string {
	if c.broken || lp == nil {
		return ""
	}
	n := min(len(tokenIDs), len(lp.Content))
	for ; c.next < n; c.next++ {
		entry := lp.Content[c.next]
		if id, err := tokenIDFromKey(entry.Token); err != nil || int64(id) != int64(tokenIDs[c.next]) {
			c.broken = true
			return ""
		}
		if c.holding {
			c.pending = append(c.pending, c.held...)
			c.holding = false
		}
		c.held = c.held[:0]
		for _, v := range entry.Bytes {
			c.held = append(c.held, byte(v))
		}
		c.heldID, c.holding = tokenIDs[c.next], true
	}
	cut := lastCompleteUTF8Boundary(c.pending)
	delta := string(c.pending[:cut])
	c.pending = c.pending[:copy(c.pending, c.pending[cut:])]
	return delta
}

func (c *committedTextStreamLegacy) finish() string {
	if c.broken {
		return ""
	}
	if c.holding && !c.decoding.IsEOS(c.heldID) {
		c.pending = append(c.pending, c.held...)
	}
	c.holding = false
	rest := string(c.pending)
	c.pending = nil
	return rest
}

func holdbackDecoding() modelmanifest.OutputDecoding {
	return modelmanifest.OutputDecoding{EOSTokenIDs: []uint32{151643, testEOSTokenID}}
}

// feed pushes tokens in chunks of the given sizes (the accumulated sequence
// grows by one chunk per push, as in reassembleChatStream) and returns every
// delta, the finish text last.
type textStreamer interface {
	push([]int, *chatRespLogprobs) string
	finish() string
}

func feedChunks(s textStreamer, tokens []genToken, chunks []int) []string {
	var ids []int
	lp := &chatRespLogprobs{}
	var deltas []string
	i := 0
	for _, size := range chunks {
		for k := 0; k < size && i < len(tokens); k, i = k+1, i+1 {
			ids = append(ids, tokens[i].id)
			lp.Content = append(lp.Content, chatLogprobEntry(tokens[i]))
		}
		deltas = append(deltas, s.push(ids, lp))
	}
	return append(deltas, s.finish())
}

func oneByOne(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = 1
	}
	return out
}

// The cases of the issue: EOS last (dropped), EOS in the middle (kept), a
// generation cut by max tokens / the duration budget that ends on an EOS
// (still dropped: the committed output drops a trailing EOS whatever the
// finish), several EOS in a row, only an EOS, split multi-byte characters
// around an EOS, and no EOS at all. Each is checked against the committed
// output (CommittedTokenCount + decodeTokensFromLogprobs) and against the old
// rule, byte for byte.
func TestCommittedTextStreamReleasesNonEOSAtOnceAndMatchesTheOldRule(t *testing.T) {
	eos2 := genToken{151643, []byte("<|endoftext|>")}
	cases := []struct {
		name   string
		tokens []genToken
	}{
		{"eos last", []genToken{hello, world, eos}},
		{"eos in the middle", []genToken{hello, eos, world}},
		{"eos in the middle then eos last", []genToken{hello, eos, world, eos}},
		{"cut by the limit on an eos", []genToken{hello, world, eos}},
		{"two eos at the end", []genToken{hello, eos, eos}},
		{"other eos id last", []genToken{hello, world, eos2}},
		{"only an eos", []genToken{eos}},
		{"eos first then text", []genToken{eos, hello}},
		{"no eos", []genToken{hello, world}},
		{"split multibyte then eos", []genToken{niHaoA, niHaoB, niHaoC, eos}},
		{"eos inside a split multibyte", []genToken{niHaoA, eos, niHaoB, niHaoC}},
		{"empty", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ids := make([]int, len(tc.tokens))
			lp := &chatRespLogprobs{}
			for i, tok := range tc.tokens {
				ids[i] = tok.id
				lp.Content = append(lp.Content, chatLogprobEntry(tok))
			}
			want, err := decodeTokensFromLogprobs(ids, lp, holdbackDecoding(), nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, chunks := range [][]int{oneByOne(len(tc.tokens)), {len(tc.tokens)}, {2, 1, 3}} {
				newDeltas := feedChunks(&committedTextStream{decoding: holdbackDecoding()}, tc.tokens, chunks)
				oldDeltas := feedChunks(&committedTextStreamLegacy{decoding: holdbackDecoding()}, tc.tokens, chunks)
				if got := strings.Join(newDeltas, ""); got != want {
					t.Fatalf("chunks %v: concat = %q, committed output = %q", chunks, got, want)
				}
				if got := strings.Join(oldDeltas, ""); got != want {
					t.Fatalf("chunks %v: old rule concat = %q, committed output = %q", chunks, got, want)
				}
			}
		})
	}
}

// The latency fix itself: a token that is not an EOS is delivered by the push
// that brings it, not one push later; an EOS is held until it is known not to
// be the last token.
func TestCommittedTextStreamDeliversANonEOSTokenWithoutWaitingForTheNext(t *testing.T) {
	s := &committedTextStream{decoding: holdbackDecoding()}
	tokens := []genToken{hello, eos, world, eos}
	deltas := feedChunks(s, tokens, oneByOne(len(tokens)))
	want := []string{"hello", "", "<|im_end|> world", "", ""}
	if fmt.Sprint(deltas) != fmt.Sprint(want) {
		t.Fatalf("deltas = %q, want %q", deltas, want)
	}
	legacy := feedChunks(&committedTextStreamLegacy{decoding: holdbackDecoding()}, tokens, oneByOne(len(tokens)))
	if legacy[0] != "" {
		t.Fatalf("the old rule delivered %q on the first push; this test assumes it held the first token", legacy[0])
	}
}

// A token id that disagrees with its logprobs entry stops the delivery at that
// position (the inference is failed afterwards by projectChatToCompletion).
func TestCommittedTextStreamStopsAtABrokenPosition(t *testing.T) {
	s := &committedTextStream{decoding: holdbackDecoding()}
	ids := []int{hello.id, world.id}
	lp := &chatRespLogprobs{Content: []chatRespLogprobContent{chatLogprobEntry(hello), chatLogprobEntry(genToken{99, []byte("x")})}}
	if got := s.push(ids[:1], lp); got != "hello" {
		t.Fatalf("first push = %q", got)
	}
	if got := s.push(ids, lp); got != "" {
		t.Fatalf("broken push = %q, want nothing", got)
	}
	if got := s.finish(); got != "" {
		t.Fatalf("finish after a broken position = %q, want nothing", got)
	}
}

// Random sequences over a small alphabet (two EOS ids, ASCII, split UTF-8
// pieces, an invalid byte) fed in random chunkings: the concatenated delivery
// equals the committed output and the old rule's, for every sequence.
func TestCommittedTextStreamMatchesTheOldRuleOnRandomSequences(t *testing.T) {
	alphabet := []genToken{hello, world, eos, {151643, []byte("<|endoftext|>")}, niHaoA, niHaoB, niHaoC, {30, []byte{0xFF}}, {31, nil}}
	rng := rand.New(rand.NewSource(8))
	for iter := 0; iter < 5000; iter++ {
		n := rng.Intn(9)
		tokens := make([]genToken, n)
		ids := make([]int, n)
		lp := &chatRespLogprobs{}
		for i := range tokens {
			tokens[i] = alphabet[rng.Intn(len(alphabet))]
			ids[i] = tokens[i].id
			lp.Content = append(lp.Content, chatLogprobEntry(tokens[i]))
		}
		var chunks []int
		for left := n; left > 0; {
			c := 1 + rng.Intn(3)
			chunks = append(chunks, c)
			left -= c
		}
		want, err := decodeTokensFromLogprobs(ids, lp, holdbackDecoding(), nil)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(feedChunks(&committedTextStream{decoding: holdbackDecoding()}, tokens, chunks), "")
		old := strings.Join(feedChunks(&committedTextStreamLegacy{decoding: holdbackDecoding()}, tokens, chunks), "")
		if got != want || old != want {
			t.Fatalf("tokens %v chunks %v: new %q old %q committed %q", ids, chunks, got, old, want)
		}
	}
}

// End to end over the SSE path: the first frame the observer receives already
// carries the first token's text (the engine sent one token per frame).
func TestChatStreamFirstFrameCarriesTheFirstToken(t *testing.T) {
	srv, _ := newChatVLLMStreamStub(t, chatGenerationChunks([]genToken{hello, world, eos}, "stop"), []string{"Qwen/Qwen3-8B"})
	svc := chainBoundLocalService(srv.URL)
	svc.SetStreamInference(true)
	obs := &recordingObserver{}
	ctx := WithInferStreamObserver(context.Background(), obs)
	if _, err := svc.Infer(ctx, chatBoundWithLimit(t, InferRequest{
		RequestID: "chat-first-frame", ModelID: testQwenModelID(), Capability: CapabilityLLMTextV1,
		Input: []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
	}, 3)); err != nil {
		t.Fatalf("Infer() error = %v", err)
	}
	var deltas []string
	for _, f := range obs.frames {
		deltas = append(deltas, f.TextDelta)
	}
	if len(deltas) == 0 || deltas[0] != "hello" {
		t.Fatalf("frame deltas = %q, want the first frame to carry %q", deltas, "hello")
	}
	if strings.Join(deltas, "") != "hello world" {
		t.Fatalf("concat(frames) = %q", strings.Join(deltas, ""))
	}
}
