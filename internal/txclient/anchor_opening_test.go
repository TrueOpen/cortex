package txclient

import (
	"strings"
	"testing"
)

// The opening is submitted once, and its deadline ends the Worker's chance to
// open at all: a message the chain refuses costs the task, so what can be
// checked here is checked here.
func TestSubmitAnchorOpeningMessage(t *testing.T) {
	good := SubmitAnchorOpeningMessage{
		TaskID:           ProtoBytes32(strings.Repeat("11", 32)),
		Positions:        []ProtoUint64{0x174577600d9bf64d, 0xfa0920fc525f5502},
		OpeningHash:      ProtoBytes32(strings.Repeat("33", 32)),
		OpeningSizeBytes: 4096,
		OpeningURI:       "https://worker.example/openings/a.ivo",
		SubmitterAddress: "trueopen1abc",
		AnchorCommitURI:  "https://worker.example/inputs/a.json",
	}
	payload, err := MarshalMessage(MsgSubmitAnchorOpening, good)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMessagePayload(MsgSubmitAnchorOpening, payload); err != nil {
		t.Fatalf("a message this node built is one it would refuse: %v", err)
	}
	if err := ValidateRequest(Request{TaskID: "t", Kind: MsgSubmitAnchorOpening, Payload: payload}); err != nil {
		t.Fatal(err)
	}

	// Equal recorded values are legal: the chain neither sorts them nor
	// requires them to differ, and collapsing them would open a position the
	// audit did not sample.
	equal := good
	equal.Positions = []ProtoUint64{12345, 12345}
	if _, err := MarshalMessage(MsgSubmitAnchorOpening, equal); err != nil {
		t.Errorf("equal positions were refused: %v", err)
	}

	for name, mutate := range map[string]func(*SubmitAnchorOpeningMessage){
		"one position":         func(m *SubmitAnchorOpeningMessage) { m.Positions = m.Positions[:1] },
		"three positions":      func(m *SubmitAnchorOpeningMessage) { m.Positions = append(m.Positions, 7) },
		"no positions":         func(m *SubmitAnchorOpeningMessage) { m.Positions = nil },
		"no opening uri":       func(m *SubmitAnchorOpeningMessage) { m.OpeningURI = "" },
		"no input uri":         func(m *SubmitAnchorOpeningMessage) { m.AnchorCommitURI = "" },
		"an empty opening":     func(m *SubmitAnchorOpeningMessage) { m.OpeningSizeBytes = 0 },
		"a short opening hash": func(m *SubmitAnchorOpeningMessage) { m.OpeningHash = "33" },
		"no submitter":         func(m *SubmitAnchorOpeningMessage) { m.SubmitterAddress = "" },
	} {
		bad := good
		mutate(&bad)
		if _, err := MarshalMessage(MsgSubmitAnchorOpening, bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
