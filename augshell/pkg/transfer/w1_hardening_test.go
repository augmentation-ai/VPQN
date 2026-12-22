// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"bytes"
	mrand "math/rand"
	"path/filepath"
	"strings"
	"testing"
)

// VPQN-W1-03: Malformed manifest chunk SHA256 (<12 chars) must return ErrInvalidHash, never slice-bounds panic.
func TestW1_VPQN_W1_03_ShortChunkSHA256NoPanicAndBounds(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenChunkStore(filepath.Join(dir, "chunks"))
	if err != nil {
		t.Fatal(err)
	}
	goodHash := strings.Repeat("a", 64)
	cases := []Manifest{
		{FileName: "f", FileSize: 1, ChunkSize: 64, FileSHA256: goodHash, Chunks: []ChunkSpec{{Index: 0, Offset: 0, Size: 1, SHA256: ""}}},
		{FileName: "f", FileSize: 1, ChunkSize: 64, FileSHA256: goodHash, Chunks: []ChunkSpec{{Index: 0, Offset: 0, Size: 1, SHA256: "abc"}}},
		{FileName: "f", FileSize: -5, ChunkSize: 64, FileSHA256: goodHash},
		{FileName: "f", FileSize: 1, ChunkSize: 64, FileSHA256: goodHash, Chunks: []ChunkSpec{{Index: 0, Offset: 0, Size: -1, SHA256: goodHash}}},
		{FileName: "f", FileSize: 1, ChunkSize: 64, FileSHA256: goodHash, Chunks: []ChunkSpec{{Index: 0, Offset: 0, Size: MaxChunkSize + 1, SHA256: goodHash}}},
	}
	for i, m := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("VPQN-W1-03 case %d PANICKED: %v", i, r)
				}
			}()
			if err := store.AssembleInRoot(m, filepath.Join(dir, "out"), "file.bin"); err == nil {
				t.Errorf("VPQN-W1-03 case %d unexpectedly succeeded", i)
			}
		}()
	}
}

func TestW1_FuzzTransferAndPathsProperty(t *testing.T) {
	rng := mrand.New(mrand.NewSource(0x5650514e03))
	alphabet := []byte("abc./\\01\x00\x0a\x1b\x7f-_.chunks")
	checks := 0
	for i := 0; i < 500; i++ {
		n := rng.Intn(40)
		b := make([]byte, n)
		for j := range b {
			b[j] = alphabet[rng.Intn(len(alphabet))]
		}
		s := string(b)
		cleaned, err := ValidateRelativeDestPath(s)
		if err == nil {
			if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.ContainsRune(cleaned, '\\') || strings.HasPrefix(cleaned, "/") || cleaned == ".chunks" || strings.HasPrefix(cleaned, ".chunks/") {
				t.Fatalf("ValidateRelativeDestPath accepted unsafe path %q -> %q", s, cleaned)
			}
		}
		// Fuzz DecompressChunk with arbitrary bytes (must never panic).
		if _, derr := DecompressChunk(b, 128); derr != nil {
			_ = derr
		}
		// Round-trip CompressChunk -> DecompressChunk on valid slice.
		if i%5 == 0 {
			comp, cerr := CompressChunk(b)
			if cerr != nil {
				t.Fatal(cerr)
			}
			got, derr := DecompressChunk(comp, 128)
			if derr != nil || !bytes.Equal(got, b) {
				t.Fatalf("round-trip failed: err=%v", derr)
			}
		}
		checks++
	}
	t.Logf("TRANSFER_W1_CHECKS=%d", checks)
}
