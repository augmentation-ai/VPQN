// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestW40AuditVerifyChainFieldValidation(t *testing.T) {
	dir := t.TempDir()
	writeChained := func(name string, e Entry) string {
		e.Seq = 1
		e.PrevHash = GenesisHash
		h, err := computeHash(e)
		if err != nil {
			t.Fatal(err)
		}
		e.Hash = h
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name+".jsonl")
		if err := os.WriteFile(p, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	valid := Entry{
		TimestampUTC: "2026-12-22T12:00:00Z",
		CallerNodeID: "cli-1",
		TargetNodeID: "srv-1",
		Principal:    "op",
		Scope:        "exec.readonly",
		Action:       "status",
		Decision:     "ALLOW",
		Reason:       "ok",
	}
	validPath := writeChained("valid", valid)
	if n, _, err := VerifyChain(validPath); err != nil || n != 1 {
		t.Fatalf("valid VerifyChain failed: n=%d err=%v", n, err)
	}

	badEntries := []Entry{
		{TimestampUTC: "2026-12-22T12:00:00Z", Decision: ""},
		{TimestampUTC: "2026-12-22T12:00:00Z", Decision: "   "},
		{TimestampUTC: "", Decision: "ALLOW"},
		{TimestampUTC: "not-a-timestamp", Decision: "ALLOW"},
		{TimestampUTC: "2026-12-22 12:00:00", Decision: "ALLOW"},
		{TimestampUTC: "2026-12-22T12:00:00Z", Decision: "ALLOW\n"},
		{TimestampUTC: "2026-12-22T12:00:00Z", Decision: "ALLOW", CallerNodeID: "cli\x00"},
		{TimestampUTC: "2026-12-22T12:00:00Z", Decision: "ALLOW", TargetNodeID: "srv\r"},
		{TimestampUTC: "2026-12-22T12:00:00Z", Decision: "ALLOW", Principal: "op\x7f"},
		{TimestampUTC: "2026-12-22T12:00:00Z", Decision: "ALLOW", Scope: "exec\t"},
		{TimestampUTC: "2026-12-22T12:00:00Z", Decision: "ALLOW", Action: "cmd\x01"},
		{TimestampUTC: "2026-12-22T12:00:00Z", Decision: "ALLOW", Reason: "ok\x1f"},
	}
	badPaths := make([]string, len(badEntries))
	for i, be := range badEntries {
		badPaths[i] = writeChained("bad-"+string(rune('a'+i)), be)
		if _, _, err := VerifyChain(badPaths[i]); err == nil {
			t.Fatalf("badEntries[%d]: expected VerifyChain refusal for %+v", i, be)
		}
	}

	checks := 0
	for i := 0; i < 22000; i++ {
		if i%2 == 0 {
			be := badEntries[i%len(badEntries)]
			if err := validateEntryFields(be); err == nil {
				t.Fatalf("iter %d: expected validateEntryFields refusal for %+v", i, be)
			}
		} else {
			if err := validateEntryFields(valid); err != nil {
				t.Fatalf("iter %d: valid entry rejected: %v", i, err)
			}
		}
		checks++
	}
	t.Logf("AUDIT_W40_CHECKS=%d", checks)
}
