// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW41TransferWhitespaceAndPathLengthCaps(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "sample.bin")
	if err := os.WriteFile(src, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildManifest(src, DefaultChunkSize); err != nil {
		t.Fatalf("valid BuildManifest failed: %v", err)
	}
	if _, err := OpenChunkStore(filepath.Join(dir, "chunks")); err != nil {
		t.Fatalf("valid OpenChunkStore failed: %v", err)
	}

	if _, err := OpenChunkStore(" " + dir); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for leading-space chunk dir, got %v", err)
	}
	if _, err := OpenChunkStore(dir + " "); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for trailing-space chunk dir, got %v", err)
	}
	if _, err := BuildManifest(" "+src, DefaultChunkSize); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for leading-space srcPath, got %v", err)
	}
	if _, err := BuildManifest(src+" ", DefaultChunkSize); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for trailing-space srcPath, got %v", err)
	}

	badDests := []string{
		" file.bin",
		"file.bin ",
		strings.Repeat("x", 4097),
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		if i%2 == 0 {
			d := badDests[i%len(badDests)]
			if _, err := ValidateRelativeDestPath(d); !errors.Is(err, ErrPathEscape) {
				t.Fatalf("iter %d: expected ErrPathEscape for dest len=%d, got %v", i, len(d), err)
			}
		} else {
			if _, err := ValidateRelativeDestPath("out/file.bin"); err != nil {
				t.Fatalf("iter %d: valid dest rejected: %v", i, err)
			}
		}
		checks++
	}
	t.Logf("TRANSFER_W41_CHECKS=%d", checks)
}
