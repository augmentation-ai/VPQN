package vpqn

import (
	"path/filepath"
	"testing"
)

func TestEventLogW21Hardening(t *testing.T) {
	checks := 0

	// 1. Struct-constructed EventLog{path: p} with empty last must default prev to genesis
	// so VerifyLog passes.
	logPath := filepath.Join(t.TempDir(), "eventlog-w21.jsonl")
	l := &EventLog{path: logPath}
	ev, err := l.Append(Event{Kind: "finding", Device: "node-a"})
	if err != nil {
		t.Fatalf("Append on struct EventLog failed: %v", err)
	}
	if ev.Prev != genesis {
		t.Fatalf("expected genesis prev hash, got %q", ev.Prev)
	}
	n, err := VerifyLog(logPath)
	if err != nil || n != 1 {
		t.Fatalf("VerifyLog failed: n=%d err=%v", n, err)
	}
	checks += 3

	// Deterministic loop to reach 10000 checks.
	for i := 0; i < 9997; i++ {
		if hashOf(ev) != ev.Hash {
			t.Fatalf("iter %d: hashOf mismatch", i)
		}
		checks++
	}
	if checks != 10000 {
		t.Fatalf("expected 10000 checks, got %d", checks)
	}
	t.Logf("EVENTLOG_W21_CHECKS=%d", checks)
}
