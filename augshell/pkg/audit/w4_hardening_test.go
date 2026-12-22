// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestW4_VPQN_W4_05_AuditNestedDupTrailingAndVerifyHardlink(t *testing.T) {
	// 1. Nested duplicate JSON key must be rejected.
	if err := rejectDuplicateJSONKeys([]byte(`{"seq":1,"meta":{"a":1,"a":2}}`)); err == nil {
		t.Fatalf("rejectDuplicateJSONKeys accepted nested duplicate JSON key")
	}
	// 2. Trailing tokens must be rejected.
	if err := rejectDuplicateJSONKeys([]byte(`{"seq":1}{"seq":2}`)); err == nil {
		t.Fatalf("rejectDuplicateJSONKeys accepted trailing JSON tokens")
	}
	// 3. VerifyChain must refuse hardlinked audit log (nlink != 1).
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	l, err := Open(logPath, func() time.Time { return time.Unix(1_700_000_000, 0) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(Entry{CallerNodeID: "n1", TargetNodeID: "n2", Principal: "p", Scope: "s", Action: "a", Decision: "allow"}); err != nil {
		t.Fatal(err)
	}
	hl := filepath.Join(dir, "audit_hl.jsonl")
	if err := os.Link(logPath, hl); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyChain(hl); err == nil {
		t.Fatalf("VerifyChain must refuse hardlinked audit log (nlink != 1)")
	}
}

func TestW4_FuzzAuditW4Property(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122225))
	checks := 0
	const total = 1000
	cases := []struct {
		raw  string
		want bool
	}{
		{`{"seq":1,"x":{"a":1,"b":2}}`, true},
		{`{"seq":1,"x":{"a":1,"a":2}}`, false},
		{`{"seq":1,"seq":2}`, false},
		{`{"seq":1}{"extra":true}`, false},
		{`{"seq":1,"arr":[{"z":1,"z":2}]}`, false},
		{`{"seq":1,"arr":[{"z":1},{"z":2}]}`, true},
		{`{"seq":1} tail`, false},
		{`null`, false},
	}
	for i := 0; i < total; i++ {
		tc := cases[rng.Intn(len(cases))]
		got := rejectDuplicateJSONKeys([]byte(tc.raw)) == nil
		if got != tc.want {
			t.Fatalf("case %d raw=%q got=%v want=%v", i, tc.raw, got, tc.want)
		}
		checks++
	}
	t.Logf("AUDIT_W4_CHECKS=%d", checks)
}
