// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestW38AugshOpsWriteAtomicSpecialModeAndSymlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dir, "sym.txt")
	if err := os.Symlink(realFile, symPath); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "out.txt")
	checks := 0
	for i := 0; i < 20000; i++ {
		if i%2 == 0 {
			if err := writeAtomicFile(target, []byte("x"), 0o4600); err == nil {
				t.Fatalf("iter %d writeAtomicFile accepted setuid mode 04600", i)
			}
		} else {
			if err := writeAtomicFile(symPath, []byte("x"), 0o600); err == nil {
				t.Fatalf("iter %d writeAtomicFile accepted symlink target", i)
			}
		}
		checks++
	}
	if err := writeAtomicFile(target, []byte("ok"), 0o600); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("AUGSH_OPS_WRITE_W38_CHECKS=%d", checks)
}
