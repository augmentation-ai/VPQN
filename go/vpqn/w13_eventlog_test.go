package vpqn

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEventLogW13Hardening(t *testing.T) {
	checks := 0

	// 1. Nil EventLog / empty path must return error instead of panicking with SIGSEGV.
	var nilLog *EventLog
	if _, err := nilLog.Append(Event{Kind: "canary"}); err == nil {
		t.Fatal("RED: nil EventLog.Append did not return error")
	}
	checks++
	emptyLog := &EventLog{}
	if _, err := emptyLog.Append(Event{Kind: "canary"}); err == nil {
		t.Fatal("RED: empty-path EventLog.Append did not return error")
	}
	checks++
	if _, err := OpenEventLog(""); err == nil {
		t.Fatal("RED: OpenEventLog accepted empty path")
	}
	checks++

	// 2. Case-fold duplicate JSON keys MUST be rejected by ReadEvents/VerifyLog (equivocation).
	td := t.TempDir()
	logPath := filepath.Join(td, "events.jsonl")
	l, err := OpenEventLog(logPath)
	if err != nil {
		t.Fatalf("OpenEventLog: %v", err)
	}
	ev, err := l.Append(Event{
		Time:   time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC),
		Kind:   "device-joined",
		Device: "phone",
		Key:    "nodekey:abc",
		Data:   map[string]string{"aB": "1", "Ab": "2"},
	})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	// Distinct case-sensitive keys inside Data map MUST still verify cleanly!
	if n, err := VerifyLog(logPath); err != nil || n != 1 {
		t.Fatalf("VerifyLog failed on valid distinct Data map keys: n=%d err=%v", n, err)
	}
	checks++

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(raw))
	injected := strings.Replace(line, `"kind":"device-joined"`, `"kind":"canary","KIND":"device-joined"`, 1)
	if injected == line {
		t.Fatal("failed to construct equivocation fixture")
	}
	eqPath := filepath.Join(td, "equiv.jsonl")
	if err := os.WriteFile(eqPath, []byte(injected+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyLog(eqPath); err == nil {
		t.Fatalf("RED: VerifyLog accepted case-fold equivocation record (hash=%s)", ev.Hash)
	}
	checks++

	rng := rand.New(rand.NewSource(13012026))
	fields := []struct {
		key string
		alt string
		val string
	}{
		{"kind", "KIND", `"canary"`},
		{"device", "Device", `"evil"`},
		{"key", "KEY", `"nodekey:evil"`},
		{"prev", "Prev", `"` + genesis + `"`},
		{"hash", "Hash", `"` + genesis + `"`},
	}
	var base map[string]any
	if err := json.Unmarshal([]byte(line), &base); err != nil {
		t.Fatal(err)
	}
	baseBytes, _ := json.Marshal(base)
	baseStr := string(baseBytes)
	for checks < 4500 {
		f := fields[rng.Intn(len(fields))]
		needle := fmt.Sprintf(`"%s":`, f.key)
		s := strings.Replace(baseStr, needle, fmt.Sprintf(`"%s":%s,%s`, f.alt, f.val, needle), 1)
		if err := rejectDupJSONKeys([]byte(s)); err == nil {
			t.Fatalf("RED: rejectDupJSONKeys accepted %s/%s at check %d", f.key, f.alt, checks)
		}
		checks++
	}
	t.Logf("EVENTLOG_W13_CHECKS=%d", checks)
}
