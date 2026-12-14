package modelmanifest

import (
	"errors"
	"testing"
)

// Package C round 5: the chat template text of the three file forms.
func TestExtractChatTemplate(t *testing.T) {
	if got, _ := ExtractChatTemplate("chat_template.jinja", []byte("{{ x }}")); got != "{{ x }}" {
		t.Fatalf("jinja %q", got)
	}
	if got, _ := ExtractChatTemplate("tokenizer_config.json", []byte(`{"chat_template":"{{ strftime_now('%d') }}"}`)); got != "{{ strftime_now('%d') }}" {
		t.Fatalf("string %q", got)
	}
	got, err := ExtractChatTemplate("tokenizer_config.json", []byte(`{"chat_template":[{"name":"default","template":"a"},{"name":"tool_use","template":"b"}]}`))
	if err != nil || got != "a\nb" {
		t.Fatalf("list %q %v", got, err)
	}
	if _, err := ExtractChatTemplate("tokenizer_config.json", []byte(`{"bos_token":"x"}`)); !errors.Is(err, ErrNoChatTemplate) {
		t.Fatalf("no template: %v", err)
	}
}
