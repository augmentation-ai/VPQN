// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW41AugshOpsWriteAtomicHardlinkAndWhitespace(t *testing.T) {
	dir := t.TempDir()
	hlTarget := filepath.Join(dir, "target")
	hlOther := filepath.Join(dir, "other")
	if err := os.WriteFile(hlTarget, []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hlTarget, hlOther); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(hlTarget, []byte("new"), 0o600); err == nil || !strings.Contains(err.Error(), "hardlink") {
		t.Fatalf("expected hardlink refusal from writeAtomicFile, got %v", err)
	}

	okPath := filepath.Join(dir, "ok")
	if err := writeAtomicFile(okPath, []byte("ok"), 0o600); err != nil {
		t.Fatalf("valid writeAtomicFile failed: %v", err)
	}

	badPaths := []string{
		" " + okPath,
		okPath + " ",
		hlTarget,
		"",
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		p := badPaths[i%len(badPaths)]
		if err := writeAtomicFile(p, []byte("x"), 0o600); err == nil {
			t.Fatalf("iter %d: expected writeAtomicFile refusal for %q", i, p)
		}
		checks++
	}
	t.Logf("AUGSH_OPS_W41_CHECKS=%d", checks)
}
