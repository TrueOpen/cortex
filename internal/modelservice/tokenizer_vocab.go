package modelservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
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
	// skips such ids, so they contribute nothing. A defined token with no
	// bytes has a non-nil empty piece.
	pieces [][]byte
	// special holds the ids flagged special in tokenizer.json's added_tokens
	// or in tokenizer_config.json's added_tokens_decoder (the union, as the
	// network's billing spec loader keeps it). The committed output renders
	// special tokens literally, so it only records the flag.
	special map[int]bool
}

// maxVocabularyTokenID bounds the id space a tokenizer.json may declare.
const maxVocabularyTokenID = 1 << 22

// ErrUnsupportedTokenizer reports a tokenizer.json whose decode is not the
// concatenation of its pieces (a decoder or model shape this file does not
// read). It is a property of the pinned bytes, so it does not change on retry.
var ErrUnsupportedTokenizer = errors.New("tokenizer is not supported")

// ErrInvalidTokenizer reports a tokenizer.json or tokenizer_config.json that
// does not parse. The bytes are pinned, so this does not change on retry
// either.
var ErrInvalidTokenizer = errors.New("tokenizer file is invalid")

// Bytes returns the bytes id contributes to a decode.
func (v *TokenVocabulary) Bytes(id int) []byte {
	if id < 0 || id >= len(v.pieces) {
		return nil
	}
	return v.pieces[id]
}

// Known reports whether the vocabulary defines id.
func (v *TokenVocabulary) Known(id int) bool {
	return id >= 0 && id < len(v.pieces) && v.pieces[id] != nil
}

// Covers reports whether the vocabulary defines every id in ids. An output
// with an id it does not define is not built from it at all: the caller
// falls back to the engine's per-token bytes for the whole output, since the
// engine's own decode (which also reads sources this vocabulary may not, or
// a newer tokenizer) is what the output is checked against.
func (v *TokenVocabulary) Covers(ids []int) bool {
	for _, id := range ids {
		if !v.Known(id) {
			return false
		}
	}
	return true
}

// IsSpecial reports whether id is flagged special in either tokenizer file.
func (v *TokenVocabulary) IsSpecial(id int) bool { return v.special[id] }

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
// tokenizer.json alone; see ParseTokenizerVocabularyWithConfig.
func ParseTokenizerVocabulary(body []byte) (*TokenVocabulary, error) {
	return ParseTokenizerVocabularyWithConfig(body, nil)
}

// ParseTokenizerVocabularyWithConfig reads the id -> bytes table of a Hugging
// Face tokenizer.json, together with the added_tokens_decoder of its
// tokenizer_config.json when config is non-nil. Two decoder shapes are
// understood:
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
// refused (ErrUnsupportedTokenizer), and the caller keeps its previous way of
// building the output.
//
// tokenizer_config.json's added_tokens_decoder is merged in as transformers
// registers it, and as the network's billing spec loader (wire
// dispatch.LoadHFTokenizerJSONWithConfig) does: an entry for an id
// tokenizer.json does not define adds that token with its content; an id
// tokenizer.json defines keeps tokenizer.json's bytes; an entry flagged
// special marks its id special either way. Some repositories list added
// tokens only there (RedHatAI/Qwen3.5-9B-FP8-dynamic's seven audio tokens
// 248070-248076), and without it the engine decoded them while this
// vocabulary did not.
func ParseTokenizerVocabularyWithConfig(body, config []byte) (*TokenVocabulary, error) {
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
		return nil, fmt.Errorf("%w: parse tokenizer.json: %v", ErrInvalidTokenizer, err)
	}
	type configToken struct {
		Content string `json:"content"`
		Special bool   `json:"special"`
	}
	configTokens := map[uint32]configToken{}
	if config != nil {
		var cfg struct {
			AddedTokensDecoder map[string]configToken `json:"added_tokens_decoder"`
		}
		if err := json.Unmarshal(config, &cfg); err != nil {
			return nil, fmt.Errorf("%w: parse tokenizer_config.json: %v", ErrInvalidTokenizer, err)
		}
		for key, token := range cfg.AddedTokensDecoder {
			id, err := strconv.ParseUint(strings.TrimSpace(key), 10, 32)
			if err != nil || id >= maxVocabularyTokenID {
				return nil, fmt.Errorf("%w: tokenizer_config.json added_tokens_decoder id %q is not a token id below %d", ErrInvalidTokenizer, key, maxVocabularyTokenID)
			}
			configTokens[uint32(id)] = token
		}
	}
	byteLevel, err := tokenizerDecoderKind(doc.Decoder)
	if err != nil {
		return nil, err
	}
	var vocab map[string]uint32
	if err := json.Unmarshal(doc.Model.Vocab, &vocab); err != nil || len(vocab) == 0 {
		return nil, fmt.Errorf("%w: tokenizer.json model %q has no token -> id vocab map", ErrUnsupportedTokenizer, doc.Model.Type)
	}
	maxID := uint32(0)
	for _, id := range vocab {
		maxID = max(maxID, id)
	}
	for _, added := range doc.AddedTokens {
		maxID = max(maxID, added.ID)
	}
	for id := range configTokens {
		maxID = max(maxID, id)
	}
	if maxID >= maxVocabularyTokenID {
		return nil, fmt.Errorf("%w: tokenizer.json declares token id %d, above %d", ErrUnsupportedTokenizer, maxID, maxVocabularyTokenID)
	}
	out := &TokenVocabulary{pieces: make([][]byte, int(maxID)+1), special: map[int]bool{}}
	for piece, id := range vocab {
		if byteLevel {
			out.pieces[id] = byteLevelPieceBytes(piece)
		} else {
			out.pieces[id] = sentencePiecePieceBytes(piece)
		}
	}
	addedTokenBytes := func(content string, special bool) []byte {
		if !byteLevel && !special {
			content = strings.ReplaceAll(content, "▁", " ")
		}
		return append([]byte{}, content...)
	}
	for _, added := range doc.AddedTokens {
		out.pieces[added.ID] = addedTokenBytes(added.Content, added.Special)
		if added.Special {
			out.special[int(added.ID)] = true
		}
	}
	for id, token := range configTokens {
		if out.pieces[id] == nil {
			out.pieces[id] = addedTokenBytes(token.Content, token.Special)
		}
		if token.Special {
			out.special[int(id)] = true
		}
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
		return false, fmt.Errorf("%w: tokenizer.json has no decoder", ErrUnsupportedTokenizer)
	}
	if decoder.Type == "ByteLevel" {
		return true, nil
	}
	if decoder.Type != "Sequence" {
		return false, fmt.Errorf("%w: tokenizer.json decoder %q", ErrUnsupportedTokenizer, decoder.Type)
	}
	var steps []step
	allByteLevel := len(decoder.Decoders) > 0
	for _, rawStep := range decoder.Decoders {
		var s step
		if err := json.Unmarshal(rawStep, &s); err != nil {
			return false, fmt.Errorf("%w: tokenizer.json decoder sequence: %v", ErrUnsupportedTokenizer, err)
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
	return false, fmt.Errorf("%w: tokenizer.json decoder Sequence%v", ErrUnsupportedTokenizer, types)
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
	return append([]byte{}, strings.ReplaceAll(piece, "▁", " ")...)
}
