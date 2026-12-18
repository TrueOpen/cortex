package chainclient

import (
	"testing"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// TestNormalizeTaskVerdictStripsThePrefixOfEveryEnumValue walks the enum from
// the generated name table rather than a hand-copied list, so a verdict added
// to task.v1 later is covered here the moment it exists.
func TestNormalizeTaskVerdictStripsThePrefixOfEveryEnumValue(t *testing.T) {
	if len(taskv1.TaskVerdict_name) == 0 {
		t.Fatal("taskv1.TaskVerdict_name is empty; the generated enum table is required for this test")
	}
	for value, name := range taskv1.TaskVerdict_name {
		got := NormalizeTaskVerdict(name)
		if got == name {
			t.Errorf("NormalizeTaskVerdict(%q) = %q, want the TASK_VERDICT_ prefix stripped", name, got)
		}
		if want := name[len("TASK_VERDICT_"):]; got != want {
			t.Errorf("NormalizeTaskVerdict(%q) = %q, want %q (enum value %d)", name, got, want, value)
		}
		// Normalizing an already-short value must be a no-op, because both
		// encodings reach this function and it cannot know which it was given.
		if again := NormalizeTaskVerdict(got); again != got {
			t.Errorf("NormalizeTaskVerdict(%q) = %q, want it unchanged on a second pass", got, again)
		}
	}
}

func TestNormalizeTaskVerdict(t *testing.T) {
	tests := []struct {
		name    string
		verdict string
		want    string
	}{
		{name: "full enum name", verdict: "TASK_VERDICT_PASS", want: "PASS"},
		{name: "already short", verdict: "PASS", want: "PASS"},
		{name: "empty stays empty", verdict: "", want: ""},
		{name: "whitespace only collapses to empty", verdict: "   ", want: ""},
		{name: "surrounding whitespace trimmed before the prefix", verdict: "  TASK_VERDICT_FAIL  ", want: "FAIL"},
		{name: "surrounding whitespace trimmed on a short value", verdict: "\tFAIL\n", want: "FAIL"},
		{name: "multi word value", verdict: "TASK_VERDICT_NO_CONSENSUS", want: "NO_CONSENSUS"},
		{name: "unspecified is normalized like any other", verdict: "TASK_VERDICT_UNSPECIFIED", want: "UNSPECIFIED"},
		// This normalizes an encoding; it is not a validator, so an unknown
		// value passes through rather than becoming an error or empty string.
		{name: "unknown value passes through", verdict: "SOMETHING_ELSE", want: "SOMETHING_ELSE"},
		// Only the leading prefix is removed. A value that merely contains the
		// prefix text keeps it.
		{name: "prefix only stripped at the front", verdict: "PASS_TASK_VERDICT_PASS", want: "PASS_TASK_VERDICT_PASS"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := NormalizeTaskVerdict(test.verdict); got != test.want {
				t.Errorf("NormalizeTaskVerdict(%q) = %q, want %q", test.verdict, got, test.want)
			}
		})
	}
}

// TestNormalizeTaskVerdictMakesTheTwoEncodingsComparable is the property the
// settlement reconciler depends on: the enum's String() and the short form a
// snapshot carries must compare equal after normalization. Comparing them
// literally is what quarantined every EventTaskSettled in production.
func TestNormalizeTaskVerdictMakesTheTwoEncodingsComparable(t *testing.T) {
	fromEvent := NormalizeTaskVerdict(taskv1.TaskVerdict_TASK_VERDICT_PASS.String())
	fromSnapshot := NormalizeTaskVerdict("PASS")
	if fromEvent != fromSnapshot {
		t.Fatalf("event encoding %q and snapshot encoding %q must normalize alike", fromEvent, fromSnapshot)
	}
	// Distinct verdicts must stay distinct: normalization must not flatten a
	// real disagreement into a match.
	if NormalizeTaskVerdict(taskv1.TaskVerdict_TASK_VERDICT_FAIL.String()) == fromSnapshot {
		t.Fatal("FAIL must not normalize equal to PASS")
	}
}
