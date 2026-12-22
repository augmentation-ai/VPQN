// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditW12Hardening(t *testing.T) {
	checks := 0

	// 1. Nil Logger / empty path must return error instead of panicking.
	var nilLogger *Logger
	if _, err := nilLogger.Append(Entry{Action: "test", Decision: "ALLOW"}); err == nil {
		t.Fatal("RED: nil Logger.Append did not return error")
	}
	checks++
	emptyLogger := &Logger{}
	if _, err := emptyLogger.Append(Entry{Action: "test", Decision: "ALLOW"}); err == nil {
		t.Fatal("RED: empty-path Logger.Append did not return error")
	}
	checks++

	// 2. Case-fold duplicate JSON keys MUST be rejected by VerifyChain (audit equivocation).
	td := t.TempDir()
	logPath := filepath.Join(td, "audit.jsonl")
	fixed := func() time.Time { return time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC) }
	l, err := Open(logPath, fixed)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	e, err := l.Append(Entry{
		CallerNodeID: "cli-1",
		TargetNodeID: "srv-1",
		Principal:    "alice",
		Scope:        "exec.readonly",
		Action:       "status",
		Decision:     "ALLOW",
	})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(raw))
	// Inject a lowercase-first equivocation key before the uppercase real field:
	// Case-sensitive parsers (jq/Python) see "DENY", Go json.Decoder sees "ALLOW" matching e.Hash!
	injected := strings.Replace(line, `"decision":"ALLOW"`, `"decision":"DENY","Decision":"ALLOW"`, 1)
	if injected == line {
		t.Fatal("failed to construct equivocation fixture")
	}
	eqPath := filepath.Join(td, "equiv.jsonl")
	if err := os.WriteFile(eqPath, []byte(injected+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyChain(eqPath); !errors.Is(err, ErrChainTampered) {
		t.Fatalf("RED: VerifyChain accepted case-fold equivocation record (hash=%s), got err=%v", e.Hash, err)
	}
	checks++

	// Valid unmodified chain must pass.
	if n, h, err := VerifyChain(logPath); err != nil || n != 1 || h != e.Hash {
		t.Fatalf("VerifyChain failed on valid log: n=%d h=%s err=%v", n, h, err)
	}
	checks++

	// 3. Deterministic fuzzing of case-folded duplicate keys across all Entry fields.
	rng := rand.New(rand.NewSource(12022026))
	fields := []struct {
		key string
		alt string
		val string
	}{
		{"seq", "SEQ", "999"},
		{"caller_node_id", "Caller_Node_ID", `"evil"`},
		{"target_node_id", "TARGET_NODE_ID", `"evil"`},
		{"principal", "Principal", `"mallory"`},
		{"scope", "SCOPE", `"exec.privileged"`},
		{"action", "Action", `"rm"`},
		{"decision", "DECISION", `"DENY"`},
		{"prev_hash", "Prev_Hash", `"` + GenesisHash + `"`},
		{"hash", "Hash", `"` + GenesisHash + `"`},
	}
	for checks < 3500 {
		f := fields[rng.Intn(len(fields))]
		needle := fmt.Sprintf(`"%s":`, f.key)
		if !strings.Contains(line, needle) {
			t.Fatalf("missing needle %s", needle)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if f.key == "seq" {
			s = strings.Replace(s, `"seq":1`, `"seq":99,"SEQ":1`, 1)
		} else {
			s = strings.Replace(s, needle, fmt.Sprintf(`"%s":%s,%s`, f.alt, f.val, needle), 1)
		}
		if err := rejectDuplicateJSONKeys([]byte(s)); err == nil {
			t.Fatalf("RED: rejectDuplicateJSONKeys accepted %s/%s at check %d", f.key, f.alt, checks)
		}
		checks++
	}
	t.Logf("AUDIT_W12_CHECKS=%d", checks)
}
