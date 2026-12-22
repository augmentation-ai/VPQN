// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"testing"
)

func TestW38TransferMissingSkipsBadHashAndTrailingSlash(t *testing.T) {
	store, err := OpenChunkStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := Manifest{
		Chunks: []ChunkSpec{
			{Index: 0, Size: 10, SHA256: "../../etc/passwd"},
			{Index: 1, Size: 10, SHA256: "NOT-A-HASH"},
		},
	}
	checks := 0
	for i := 0; i < 20000; i++ {
		if i%2 == 0 {
			if got := store.Missing(m); len(got) != 0 {
				t.Fatalf("iter %d Missing returned malformed hashes: %+v", i, got)
			}
		} else {
			if _, err := ValidateRelativeDestPath("dir/file/"); err == nil {
				t.Fatalf("iter %d ValidateRelativeDestPath accepted trailing slash", i)
			}
		}
		checks++
	}
	if _, err := ValidateRelativeDestPath("dir/file.bin"); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("TRANSFER_W38_CHECKS=%d", checks)
}
