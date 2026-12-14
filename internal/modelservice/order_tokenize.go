package modelservice

import (
	"context"
	"encoding/json"
	"fmt"
)

// OrderInputTokenizer is the optional model-service capability the V1 panel's
// billing check uses (C6 §3.2, text input tokens): the token ids the locked
// tokenizer gives the order's input exactly as this node's inference path
// would render it, and the bytes a list of ids decodes to. LocalService
// implements it against vLLM's /tokenize and /detokenize.
type OrderInputTokenizer interface {
	TokenizeOrderInput(ctx context.Context, modelID, profileVersion string, input []byte) ([]uint32, error)
	DetokenizeIDs(ctx context.Context, modelID, profileVersion string, ids []uint32) ([]byte, error)
}

var _ OrderInputTokenizer = (*LocalService)(nil)

// tokenizeChatRequest is vLLM's chat form of POST /tokenize: the messages are
// rendered with the served model's chat template and a generation prompt, as
// /v1/chat/completions renders them.
type tokenizeChatRequest struct {
	Model               string          `json:"model"`
	Messages            json.RawMessage `json:"messages"`
	Tools               json.RawMessage `json:"tools,omitempty"`
	AddGenerationPrompt bool            `json:"add_generation_prompt"`
}

// TokenizeOrderInput tokenizes the order input the way inferGenerate sends it:
// a chat request (a "messages" field) through the chat template with a
// generation prompt, any other input as the raw completion prompt with the
// tokenizer's special tokens (the /v1/completions default).
func (s *LocalService) TokenizeOrderInput(ctx context.Context, modelID, profileVersion string, input []byte) ([]uint32, error) {
	profile, err := s.resolveLocalProfile(ctx, modelID, profileVersion)
	if err != nil {
		return nil, err
	}
	chat, isChat, err := parseChatInferInput(input)
	if err != nil {
		return nil, err
	}
	var resp tokenizeResponse
	if isChat {
		err = s.postIdempotent(ctx, "/tokenize", tokenizeChatRequest{Model: profile.ServedModel, Messages: chat.Messages,
			Tools: chat.Tools, AddGenerationPrompt: true}, &resp)
	} else {
		err = s.postIdempotent(ctx, "/tokenize", tokenizeRequest{Model: profile.ServedModel, Prompt: string(input), AddSpecialTokens: true}, &resp)
	}
	if err != nil {
		return nil, fmt.Errorf("modelservice local: tokenize the order input: %w", err)
	}
	out := make([]uint32, len(resp.Tokens))
	for i, id := range resp.Tokens {
		if id < 0 {
			return nil, fmt.Errorf("modelservice local: /tokenize returned a negative token id")
		}
		out[i] = uint32(id)
	}
	return out, nil
}

// DetokenizeIDs decodes ids with the served model's tokenizer.
func (s *LocalService) DetokenizeIDs(ctx context.Context, modelID, profileVersion string, ids []uint32) ([]byte, error) {
	profile, err := s.resolveLocalProfile(ctx, modelID, profileVersion)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return []byte{}, nil
	}
	in := make([]int, len(ids))
	for i, id := range ids {
		in[i] = int(id)
	}
	return s.detokenizeIDs(ctx, profile.ServedModel, in)
}
