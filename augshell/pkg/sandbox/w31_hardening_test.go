// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package sandbox

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestW31SandboxReadFileMaxInt64OverflowAndNilReject(t *testing.T) {
	checks := 0
	const iters = 7000

	dir := t.TempDir()
	want := []byte("w31-confined-payload")
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), want, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cfs, err := OpenConfinedFS(dir)
	if err != nil {
		t.Fatalf("OpenConfinedFS: %v", err)
	}
	defer cfs.Close()

	for i := 0; i < iters; i++ {
		var nilCFS *ConfinedFS
		if err := nilCFS.rejectSymlinkComponents("a/b"); err == nil {
			t.Fatalf("nil ConfinedFS.rejectSymlinkComponents returned nil")
		}
		checks++

		got, err := cfs.ReadFile("f.txt", math.MaxInt64)
		if err != nil {
			t.Fatalf("ReadFile(MaxInt64) err=%v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("ReadFile(MaxInt64) truncated: got %d bytes want %d bytes", len(got), len(want))
		}
		checks++
	}

	t.Logf("SANDBOX_W31_CHECKS=%d", checks)
}
