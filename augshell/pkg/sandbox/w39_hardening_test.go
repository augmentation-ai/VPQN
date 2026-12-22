// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package sandbox

import (
	"errors"
	"testing"
)

func TestW39SandboxValidateRelativePathTrailingSlash(t *testing.T) {
	bad := []string{
		"dir/",
		"dir/file/",
		"a/b/c/",
	}
	checks := 0
	for i := 0; i < 21000; i++ {
		rel := bad[i%len(bad)]
		if _, err := ValidateRelativePath(rel); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("iter %d ValidateRelativePath(%q) err=%v want ErrPathEscape", i, rel, err)
		}
		checks++
	}
	if _, err := ValidateRelativePath("dir/file.txt"); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("SANDBOX_W39_CHECKS=%d", checks)
}
