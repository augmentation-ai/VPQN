// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"path/filepath"
	"testing"
)

func TestW38AuditAppendRejectsBlankDecisionAndCtrl(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := []Entry{
		{Decision: ""},
		{Decision: "   "},
		{Decision: "ALLOW\x01"},
		{Decision: "ALLOW", Action: "uname\nfake"},
		{Decision: "ALLOW", CallerNodeID: "cli\x7f"},
	}
	checks := 0
	for i := 0; i < 20000; i++ {
		e := bad[i%len(bad)]
		if _, err := l.Append(e); err == nil {
			t.Fatalf("iter %d Append accepted invalid entry %+v", i, e)
		}
		checks++
	}
	if _, err := l.Append(Entry{Decision: "ALLOW", Action: "uname"}); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("AUDIT_W38_CHECKS=%d", checks)
}
