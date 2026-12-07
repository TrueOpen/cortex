package imgvid

import (
	"errors"
	"strings"
	"testing"
)

// Nesting deeper than 64 levels is not_json in every input form, as the Task Builder and the checker rule it,
// whatever later rule the input would also break; a bracket inside a string does not count.
func TestDeepNestingIsNotJSON(t *testing.T) {
	deep := `{"prompt":"a","negative_prompt":"","seed":"1","guidance_milli":7500,"x":` + strings.Repeat("[", 64) + strings.Repeat("]", 64) + `}`
	var invalid *InputError
	if _, err := ParseInput([]byte(deep)); !errors.As(err, &invalid) || invalid.Reason != ReasonNotJSON {
		t.Fatalf("65 levels: %v", err)
	}
	shallow := `{"prompt":"a","negative_prompt":"","seed":"1","guidance_milli":7500,"x":` + strings.Repeat("[", 63) + strings.Repeat("]", 63) + `}`
	if _, err := ParseInput([]byte(shallow)); !errors.As(err, &invalid) || invalid.Reason != ReasonUnknownKey {
		t.Fatalf("64 levels: %v", err)
	}
	quoted := `{"prompt":"` + strings.Repeat("[", 100) + `\"{","negative_prompt":"","seed":"1","guidance_milli":7500}`
	if _, err := ParseInput([]byte(quoted)); err != nil {
		t.Fatalf("brackets in a string: %v", err)
	}
	if _, err := ParseSpeechInputForm([]byte(`{"text":`+strings.Repeat("[", 65)+strings.Repeat("]", 65)+`}`), SpeechInputQwenCustom); !errors.As(err, &invalid) || invalid.Reason != ReasonNotJSON {
		t.Fatalf("speech text form: %v", err)
	}
}
