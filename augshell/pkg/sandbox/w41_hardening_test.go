// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package sandbox

import (
	"errors"
	"strings"
	"testing"
)

func TestW41SandboxPathWhitespaceAndLengthCaps(t *testing.T) {
	dir := t.TempDir()
	if _, err := ValidateRootDir(dir); err != nil {
		t.Fatalf("valid ValidateRootDir failed: %v", err)
	}
	if _, err := ValidateRelativePath("dir/file.txt"); err != nil {
		t.Fatalf("valid ValidateRelativePath failed: %v", err)
	}

	badRels := []string{
		" dir/file.txt",
		"dir/file.txt ",
		"dir/file.txt\n",
		strings.Repeat("a", 4097),
	}
	badRoots := []string{
		" " + dir,
		dir + " ",
		dir + "\n",
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		if i%2 == 0 {
			rel := badRels[i%len(badRels)]
			if _, err := ValidateRelativePath(rel); !errors.Is(err, ErrPathEscape) {
				t.Fatalf("iter %d: expected ErrPathEscape for rel len=%d, got %v", i, len(rel), err)
			}
		} else {
			r := badRoots[i%len(badRoots)]
			if _, err := ValidateRootDir(r); !errors.Is(err, ErrPathEscape) {
				t.Fatalf("iter %d: expected ErrPathEscape for root %q, got %v", i, r, err)
			}
		}
		checks++
	}
	t.Logf("SANDBOX_W41_CHECKS=%d", checks)
}
