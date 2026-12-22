package vpqn

import (
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestW4_VPQN_W4_04_08_EventLogNestedDupJSONTrailingAndHardlink(t *testing.T) {
	// 1. Nested duplicate JSON keys in data object must be rejected.
	if err := rejectDupJSONKeys([]byte(`{"seq":1,"data":{"k":"1","k":"2"}}`)); err == nil {
		t.Fatalf("rejectDupJSONKeys accepted nested duplicate JSON keys")
	}
	// 2. Trailing tokens after JSON object must be rejected.
	if err := rejectDupJSONKeys([]byte(`{"seq":1}{"extra":2}`)); err == nil {
		t.Fatalf("rejectDupJSONKeys accepted trailing JSON tokens")
	}
	// 3. Hardlinked event log (nlink != 1) must be refused on ReadEvents and Append.
	dir := t.TempDir()
	src := filepath.Join(dir, "events.jsonl")
	el, err := OpenEventLog(src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := el.Append(Event{Kind: "device-joined", Device: "d1"}); err != nil {
		t.Fatal(err)
	}
	hl := filepath.Join(dir, "events_hl.jsonl")
	if err := os.Link(src, hl); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEvents(hl); err == nil {
		t.Fatalf("ReadEvents must refuse hardlinked event log (nlink != 1)")
	}
	if _, err := el.Append(Event{Kind: "device-left", Device: "d1"}); err == nil {
		t.Fatalf("EventLog.Append must refuse hardlinked event log (nlink != 1)")
	}
}

func TestW4_FuzzEventLogW4Property(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122224))
	checks := 0
	const total = 1000
	cases := []struct {
		raw  string
		want bool
	}{
		{`{"seq":1,"data":{"a":"1","b":"2"}}`, true},
		{`{"seq":1,"data":{"a":"1","a":"2"}}`, false},
		{`{"seq":1,"seq":2}`, false},
		{`{"seq":1}{}`, false},
		{`{"seq":1,"arr":[{"x":1,"x":2}]}`, false},
		{`{"seq":1,"arr":[{"x":1},{"x":2}]}`, true},
		{`{"seq":1} garbage`, false},
		{`{bad`, false},
	}
	for i := 0; i < total; i++ {
		tc := cases[rng.Intn(len(cases))]
		got := rejectDupJSONKeys([]byte(tc.raw)) == nil
		if got != tc.want {
			t.Fatalf("case %d raw=%q got=%v want=%v", i, tc.raw, got, tc.want)
		}
		checks++
	}
	t.Logf("EVENTLOG_W4_CHECKS=%d", checks)
}
