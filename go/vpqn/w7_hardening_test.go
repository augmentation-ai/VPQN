package vpqn

import (
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW7_VPQN_W7_06_EventLogRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "events.jsonl")
	el, err := OpenEventLog(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := el.Append(Event{Kind: "finding", Device: "dev-a"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	injected := strings.Replace(string(raw), `,"hash":`, `,"injected":"evil","hash":`, 1)
	if injected == string(raw) {
		t.Fatal("failed to construct injected event line")
	}
	if err := os.WriteFile(p, []byte(injected), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyLog(p); err == nil {
		t.Fatalf("VerifyLog accepted unhashed injected unknown JSON field")
	}
}

func TestW7_FuzzEventLogStrictDecode(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122276))
	dir := t.TempDir()
	checks := 0
	for i := 0; i < 2000; i++ {
		if i%2 == 0 {
			if err := rejectDupJSONKeys([]byte(fmt.Sprintf(`{"seq":%d,"seq":%d}`, rng.Intn(100), rng.Intn(100)))); err == nil {
				t.Fatalf("rejectDupJSONKeys accepted dup")
			}
		} else {
			p := filepath.Join(dir, fmt.Sprintf("u%d.jsonl", i%4))
			if i < 8 {
				_ = os.WriteFile(p, []byte(`{"seq":1,"unknown_w7":true}`+"\n"), 0o600)
			}
			if _, err := VerifyLog(p); err == nil {
				t.Fatalf("VerifyLog accepted unknown field")
			}
		}
		checks++
	}
	t.Logf("VPQN_W7_CHECKS=%d", checks)
}
