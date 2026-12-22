// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestW7_VPQN_W7_03_UnknownFieldInjectionRejected(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	l, err := Open(p, func() time.Time { return time.Unix(1_765_000_000, 0).UTC() })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(Entry{
		CallerNodeID: "a",
		TargetNodeID: "b",
		Principal:    "op",
		Scope:        "exec.readonly",
		Action:       "uname",
		Decision:     "ALLOW",
		Reason:       "ok",
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	injected := strings.Replace(string(raw), `,"hash":`, `,"injected_override":"DENY","hash":`, 1)
	if injected == string(raw) {
		t.Fatal("failed to construct injected line")
	}
	if err := os.WriteFile(p, []byte(injected), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyChain(p); err == nil {
		t.Fatalf("VerifyChain accepted unhashed injected unknown JSON field")
	}
}

func TestW7_FuzzAuditUnknownFieldsAndDup(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122273))
	dir := t.TempDir()
	checks := 0
	for i := 0; i < 2000; i++ {
		if i%4 == 0 {
			line := fmt.Sprintf(`{"seq":%d,"extra_%d":"x"}`, i, rng.Intn(100))
			if err := rejectDuplicateJSONKeys([]byte(line)); err != nil {
				t.Fatalf("rejectDuplicateJSONKeys failed valid object: %v", err)
			}
		} else if i%4 == 1 {
			line := `{"seq":1,"seq":2}`
			if err := rejectDuplicateJSONKeys([]byte(line)); err == nil {
				t.Fatalf("rejectDuplicateJSONKeys accepted duplicate key")
			}
		} else if i%4 == 2 {
			line := `{"seq":1} garbage`
			if err := rejectDuplicateJSONKeys([]byte(line)); err == nil {
				t.Fatalf("rejectDuplicateJSONKeys accepted trailing garbage")
			}
		} else {
			p := filepath.Join(dir, fmt.Sprintf("u%d.jsonl", i%4))
			if i == 3 {
				_ = os.WriteFile(p, []byte(`{"seq":1,"rogue":true}`+"\n"), 0o600)
			}
			if i%16 == 3 {
				if _, _, err := VerifyChain(filepath.Join(dir, "u3.jsonl")); err == nil {
					t.Fatalf("VerifyChain accepted rogue unknown field")
				}
			}
		}
		checks++
	}
	t.Logf("AUDIT_W7_CHECKS=%d", checks)
}
