// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"errors"
	"strings"
	"testing"
)

func TestW42ProtoCleanSafeDestBounds(t *testing.T) {
	dir := t.TempDir()
	if _, err := cleanSafeDest(dir, "ok/file.bin"); err != nil {
		t.Fatalf("valid cleanSafeDest failed: %v", err)
	}
	badRoots := []string{
		" " + dir,
		dir + " ",
		"\t" + dir,
		strings.Repeat("r", 4097),
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		r := badRoots[i%len(badRoots)]
		if _, err := cleanSafeDest(r, "ok.bin"); !errors.Is(err, ErrUnsafeDestPath) {
			t.Fatalf("iter %d: expected ErrUnsafeDestPath for root len=%d, got %v", i, len(r), err)
		}
		checks++
	}
	t.Logf("PROTO_W42_CHECKS=%d", checks)
}
