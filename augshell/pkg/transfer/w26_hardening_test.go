// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW26TransferPathHygiene(t *testing.T) {
	tmp := t.TempDir()
	store, err := OpenChunkStore(filepath.Join(tmp, "chunks"))
	if err != nil {
		t.Fatalf("OpenChunkStore: %v", err)
	}
	emptyHash := sha256.Sum256(nil)
	m := Manifest{
		FileName:   "empty.bin",
		FileSize:   0,
		ChunkSize:  1024,
		FileSHA256: hex.EncodeToString(emptyHash[:]),
	}

	checks := 0
	const iters = 2500
	badPaths := []string{"", "   ", "/tmp/bad\x00dir", "/tmp/bad\ndir"}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	work := filepath.Join(tmp, "wd")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Chdir(work); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	for i := 0; i < iters; i++ {
		p := badPaths[i%len(badPaths)]
		if _, err := OpenChunkStore(p); err == nil {
			t.Fatalf("iter %d: OpenChunkStore(%q) unexpectedly succeeded", i, p)
		}
		checks++

		if err := store.Assemble(m, p); err == nil {
			t.Fatalf("iter %d: Assemble(m, %q) unexpectedly succeeded", i, p)
		}
		// Fail closed without creating temp files in CWD.
		if p == "" || strings.TrimSpace(p) == "" {
			if entries, rerr := os.ReadDir(work); rerr == nil && len(entries) != 0 {
				t.Fatalf("iter %d: Assemble(m, %q) left %d temp files in CWD", i, p, len(entries))
			}
			if !strings.Contains(strings.ToLower(func() string {
				e := store.Assemble(m, p)
				if e == nil {
					return ""
				}
				return e.Error()
			}()), "path") && !strings.Contains(strings.ToLower(func() string {
				e := store.Assemble(m, p)
				if e == nil {
					return ""
				}
				return e.Error()
			}()), "unsafe") {
				t.Fatalf("iter %d: Assemble(m, %q) did not reject path upfront", i, p)
			}
		}
		checks++

		if err := store.AssembleInRoot(m, p, "ok.bin"); err == nil {
			t.Fatalf("iter %d: AssembleInRoot(m, %q, ok.bin) unexpectedly succeeded", i, p)
		}
		checks++

		if err := store.AssembleInRoot(m, filepath.Join(tmp, "root"), "bad\x00.bin"); err == nil {
			t.Fatalf("iter %d: AssembleInRoot control relPath unexpectedly succeeded", i)
		}
		checks++
	}
	t.Logf("TRANSFER_W26_CHECKS=%d", checks)
}
