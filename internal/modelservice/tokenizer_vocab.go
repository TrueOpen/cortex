package modelservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// The committed output is decode(T minus one trailing EOS) under the profile's
// tokenizer. The chat path used to build it from vLLM's per-token logprob
// bytes, which are not the tokens' bytes: vLLM renders each token on its own,
// and a token that ends inside a multi-byte character is given as "" or as a
// U+FFFD it then cannot take back (Qwen3 "Ġåĩ" + "½æķ°" arrived as "�数"
// instead of " 函数"). Those outputs failed this node's own decode
// corroboration and the task failed. TokenVocabulary is the profile's own
// id -> bytes table, read from the tokenizer.json the profile manifest pins,
// so the committed output is the concatenation of the generated ids' real
// bytes -- what the tokenizer's decode produces.

// TokenVocabulary maps every token id of a tokenizer.json to the bytes its
// decode contributes.
type TokenVocabulary struct {
	// pieces[id] is nil for an id the tokenizer has no token for; HF decode
	// skips such ids, so they contribute nothing.
	pieces [][]byte
}

// maxVocabularyTokenID bounds the id space a tokenizer.json may declare.
const maxVocabularyTokenID = 1 << 22

// Bytes returns the bytes id contributes to a decode.
func (v *TokenVocabulary) Bytes(id int) []byte {
	if id < 0 || id >= len(v.pieces) {
		return nil
	}
	return v.pieces[id]
}

// Decode is the committed output of ids under this vocabulary: the ids' bytes
// concatenated, with ill-formed UTF-8 -- a generation cut inside a character,
// or byte-level tokens that never form one -- folded to U+FFFD by maximal
// subpart (CanonicalUTF8), exactly as the tokenizer's own decode renders it.
func (v *TokenVocabulary) Decode(ids []int) []byte {
	var raw []byte
	for _, id := range ids {
		raw = append(raw, v.Bytes(id)...)
	}
	return CanonicalUTF8(raw)
}

// ParseTokenizerVocabulary reads the id -> bytes table of a Hugging Face
// tokenizer.json. Two decoder shapes are understood:
//
//   - ByteLevel (GPT-2, Qwen, Llama 3): every vocabulary piece is mapped back
//     through the GPT-2 byte table. A piece with a character outside the
//     table contributes its own UTF-8, as the ByteLevel decoder does.
//   - SentencePiece with byte fallback, decoded by exactly
//     Sequence[Replace("▁" -> " "), ByteFallback, Fuse] (Gemma): a "<0xHH>"
//     piece is that one byte, any other piece is its text with U+2581 as a
//     space.
//
// Added tokens contribute their content (special tokens rendered literally,
// as output_decoding.render_special_tokens requires); a non-special added
// token of a SentencePiece vocabulary also has U+2581 as a space, as its
// decode does. Any other decoder -- a Strip or Metaspace that rewrites the
// start of the text, a WordPiece, a model without a token -> id map -- is
// refused, and the caller keeps its previous way of building the output.
func ParseTokenizerVocabulary(body []byte) (*TokenVocabulary, error) {
	var doc struct {
		Model struct {
			Type  string          `json:"type"`
			Vocab json.RawMessage `json:"vocab"`
		} `json:"model"`
		Decoder     json.RawMessage `json:"decoder"`
		AddedTokens []struct {
			ID      uint32 `json:"id"`
			Content string `json:"content"`
			Special bool   `json:"special"`
		} `json:"added_tokens"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse tokenizer.json: %w", err)
	}
	byteLevel, err := tokenizerDecoderKind(doc.Decoder)
	if err != nil {
		return nil, err
	}
	var vocab map[string]uint32
	if err := json.Unmarshal(doc.Model.Vocab, &vocab); err != nil || len(vocab) == 0 {
		return nil, fmt.Errorf("tokenizer.json model %q has no token -> id vocab map", doc.Model.Type)
	}
	maxID := uint32(0)
	for _, id := range vocab {
		maxID = max(maxID, id)
	}
	for _, added := range doc.AddedTokens {
		maxID = max(maxID, added.ID)
	}
	if maxID >= maxVocabularyTokenID {
		return nil, fmt.Errorf("tokenizer.json declares token id %d, above %d", maxID, maxVocabularyTokenID)
	}
	out := &TokenVocabulary{pieces: make([][]byte, int(maxID)+1)}
	for piece, id := range vocab {
		if byteLevel {
			out.pieces[id] = byteLevelPieceBytes(piece)
		} else {
			out.pieces[id] = sentencePiecePieceBytes(piece)
		}
	}
	for _, added := range doc.AddedTokens {
		content := added.Content
		if !byteLevel && !added.Special {
			content = strings.ReplaceAll(content, "▁", " ")
		}
		out.pieces[added.ID] = []byte(content)
	}
	return out, nil
}

// tokenizerDecoderKind reports whether decoder is the ByteLevel shape (true)
// or the SentencePiece byte-fallback shape (false), and refuses anything else.
func tokenizerDecoderKind(raw json.RawMessage) (bool, error) {
	type step struct {
		Type    string `json:"type"`
		Content string `json:"content"`
		Pattern struct {
			String *string `json:"String"`
		} `json:"pattern"`
		Decoders []json.RawMessage `json:"decoders"`
	}
	var decoder step
	if len(bytes.TrimSpace(raw)) == 0 || json.Unmarshal(raw, &decoder) != nil {
		return false, errors.New("tokenizer.json has no decoder")
	}
	if decoder.Type == "ByteLevel" {
		return true, nil
	}
	if decoder.Type != "Sequence" {
		return false, fmt.Errorf("tokenizer.json decoder %q is not supported", decoder.Type)
	}
	var steps []step
	allByteLevel := len(decoder.Decoders) > 0
	for _, rawStep := range decoder.Decoders {
		var s step
		if err := json.Unmarshal(rawStep, &s); err != nil {
			return false, fmt.Errorf("tokenizer.json decoder sequence: %w", err)
		}
		steps = append(steps, s)
		allByteLevel = allByteLevel && s.Type == "ByteLevel"
	}
	if allByteLevel {
		return true, nil
	}
	if len(steps) == 3 && steps[0].Type == "Replace" && steps[0].Pattern.String != nil && *steps[0].Pattern.String == "▁" && steps[0].Content == " " &&
		steps[1].Type == "ByteFallback" && steps[2].Type == "Fuse" {
		return false, nil
	}
	types := make([]string, len(steps))
	for i, s := range steps {
		types[i] = s.Type
	}
	return false, fmt.Errorf("tokenizer.json decoder Sequence%v is not supported", types)
}

// gpt2ByteDecoder inverts GPT-2's bytes_to_unicode: the printable bytes stand
// for themselves and the other 68 are shifted to U+0100 onwards, in order.
var gpt2ByteDecoder = func() map[rune]byte {
	out := make(map[rune]byte, 256)
	next := rune(256)
	for b := 0; b < 256; b++ {
		if b >= '!' && b <= '~' || b >= 0xA1 && b <= 0xAC || b >= 0xAE && b <= 0xFF {
			out[rune(b)] = byte(b)
			continue
		}
		out[next] = byte(b)
		next++
	}
	return out
}()

func byteLevelPieceBytes(piece string) []byte {
	out := make([]byte, 0, len(piece))
	for _, r := range piece {
		b, ok := gpt2ByteDecoder[r]
		if !ok {
			// The ByteLevel decoder renders a piece it cannot map as its own
			// UTF-8, whole.
			return []byte(piece)
		}
		out = append(out, b)
	}
	return out
}

func sentencePiecePieceBytes(piece string) []byte {
	if len(piece) == 6 && strings.HasPrefix(piece, "<0x") && strings.HasSuffix(piece, ">") {
		if v, err := strconv.ParseUint(piece[3:5], 16, 8); err == nil {
			return []byte{byte(v)}
		}
	}
	return []byte(strings.ReplaceAll(piece, "▁", " "))
}

// TokenizerSource returns the bytes of the tokenizer.json a registered
// profile's manifest pins, verified against the manifest's digest, or
// (nil, nil) when the manifest pins none. *modelmanifest.Fetcher implements
// it.
type TokenizerSource interface {
	TokenizerJSON(context.Context, chainclient.CurrentProfileSnapshot) ([]byte, error)
}

// SetTokenizerSource installs where profile tokenizers come from. Without one
// every chat output is built from the engine's per-token logprob bytes, the
// behaviour before vocabularies were read.
func (s *LocalService) SetTokenizerSource(source TokenizerSource) {
	s.mu.Lock()
	s.tokenizerSource = source
	s.mu.Unlock()
}

// vocabularyRetry is how long a profile whose tokenizer could not be read or
// parsed is served without one before the next attempt.
const vocabularyRetry = time.Minute

type vocabularyEntry struct {
	vocab   *TokenVocabulary
	retryAt time.Time
}

// vocabularyFor returns the vocabulary the committed output of profile is
// built from, or nil to build it from the engine's per-token bytes as before:
// on the dev path, without a tokenizer source, when the manifest pins no
// tokenizer.json, or when it cannot be obtained or parsed. A missing
// vocabulary never fails the task -- the decode corroboration still judges
// whatever is built -- and a failure is retried after vocabularyRetry. One
// load runs at a time (vocabLoadMu) and a lookup never waits for one; a
// loaded vocabulary is kept for the life of the process, since a
// manifest_hash never changes what it pins.
func (s *LocalService) vocabularyFor(ctx context.Context, profile localModelProfile) *TokenVocabulary {
	if profile.chain == nil {
		return nil
	}
	s.mu.RLock()
	source := s.tokenizerSource
	s.mu.RUnlock()
	if source == nil {
		return nil
	}
	key := profile.chain.ManifestHash.Hex()
	if vocab, settled := s.cachedVocabulary(key); settled {
		return vocab
	}
	s.vocabLoadMu.Lock()
	defer s.vocabLoadMu.Unlock()
	if vocab, settled := s.cachedVocabulary(key); settled {
		// Another task loaded it, or failed to, while this one waited.
		return vocab
	}
	vocab, err := loadVocabulary(ctx, source, *profile.chain)
	entry := vocabularyEntry{vocab: vocab}
	switch {
	case err != nil:
		slog.Default().Warn("profile tokenizer unavailable; committed outputs are built from the engine's per-token bytes",
			"model_id", profile.ModelID, "profile_version", profile.ProfileVersion, "manifest_hash", key, "error", err)
		entry.retryAt = time.Now().Add(vocabularyRetry)
	case vocab == nil:
		// The manifest pins no tokenizer.json: that does not change, but a
		// later attempt costs only a manifest cache read, so the same retry
		// applies.
		entry.retryAt = time.Now().Add(vocabularyRetry)
	default:
		slog.Default().Info("profile tokenizer loaded; committed outputs are built from its vocabulary",
			"model_id", profile.ModelID, "profile_version", profile.ProfileVersion, "manifest_hash", key, "tokens", len(vocab.pieces))
	}
	s.vocabMu.Lock()
	if s.vocabularies == nil {
		s.vocabularies = make(map[string]vocabularyEntry)
	}
	s.vocabularies[key] = entry
	s.vocabMu.Unlock()
	return vocab
}

// cachedVocabulary returns the cached outcome for key and whether it is still
// settled: a loaded vocabulary always is, a failure until its retryAt.
func (s *LocalService) cachedVocabulary(key string) (*TokenVocabulary, bool) {
	s.vocabMu.Lock()
	defer s.vocabMu.Unlock()
	entry, ok := s.vocabularies[key]
	if !ok || entry.vocab == nil && !time.Now().Before(entry.retryAt) {
		return nil, false
	}
	return entry.vocab, true
}

func loadVocabulary(ctx context.Context, source TokenizerSource, profile chainclient.CurrentProfileSnapshot) (*TokenVocabulary, error) {
	body, err := source.TokenizerJSON(ctx, profile)
	if err != nil || body == nil {
		return nil, err
	}
	return ParseTokenizerVocabulary(body)
}
