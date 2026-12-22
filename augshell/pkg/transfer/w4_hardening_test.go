// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"crypto/sha256"
	"encoding/hex"
	"math/rand"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/blake3"
)

func TestW4_VPQN_W4_07_ManifestSequentialIndexAndOffset(t *testing.T) {
	cs, err := OpenChunkStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c0 := []byte("hello-")
	c1 := []byte("world!")
	s0 := sha256.Sum256(c0)
	h0 := hex.EncodeToString(s0[:])
	s1 := sha256.Sum256(c1)
	h1 := hex.EncodeToString(s1[:])
	if err := cs.Put(h0, c0); err != nil {
		t.Fatal(err)
	}
	if err := cs.Put(h1, c1); err != nil {
		t.Fatal(err)
	}
	full := append(append([]byte{}, c0...), c1...)
	fsha := sha256.Sum256(full)
	fshaHex := hex.EncodeToString(fsha[:])
	fb3 := blake3.Sum256Hex(full)
	dstDir := t.TempDir()

	// 1. Wrong chunk Index (duplicate 0) must be rejected.
	badIdx := Manifest{
		FileSize:   int64(len(full)),
		FileSHA256: fshaHex,
		FileBLAKE3: fb3,
		Chunks: []ChunkSpec{
			{Index: 0, Offset: 0, Size: len(c0), SHA256: h0, BLAKE3: blake3.Sum256Hex(c0)},
			{Index: 0, Offset: int64(len(c0)), Size: len(c1), SHA256: h1, BLAKE3: blake3.Sum256Hex(c1)},
		},
	}
	if err := cs.AssembleInRoot(badIdx, dstDir, "bad_idx.bin"); err == nil {
		t.Fatalf("AssembleInRoot accepted duplicate chunk Index")
	}

	// 2. Non-contiguous chunk Offset must be rejected.
	badOff := Manifest{
		FileSize:   int64(len(full)),
		FileSHA256: fshaHex,
		FileBLAKE3: fb3,
		Chunks: []ChunkSpec{
			{Index: 0, Offset: 0, Size: len(c0), SHA256: h0, BLAKE3: blake3.Sum256Hex(c0)},
			{Index: 1, Offset: 999, Size: len(c1), SHA256: h1, BLAKE3: blake3.Sum256Hex(c1)},
		},
	}
	if err := cs.AssembleInRoot(badOff, dstDir, "bad_off.bin"); err == nil {
		t.Fatalf("AssembleInRoot accepted non-contiguous chunk Offset")
	}

	// 3. Valid sequential manifest must succeed.
	good := Manifest{
		FileSize:   int64(len(full)),
		FileSHA256: fshaHex,
		FileBLAKE3: fb3,
		Chunks: []ChunkSpec{
			{Index: 0, Offset: 0, Size: len(c0), SHA256: h0, BLAKE3: blake3.Sum256Hex(c0)},
			{Index: 1, Offset: int64(len(c0)), Size: len(c1), SHA256: h1, BLAKE3: blake3.Sum256Hex(c1)},
		},
	}
	if err := cs.AssembleInRoot(good, dstDir, "good.bin"); err != nil {
		t.Fatalf("valid manifest failed: %v", err)
	}
}

func TestW4_FuzzTransferPathW4Property(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122227))
	checks := 0
	const total = 1000
	bad := []string{"../x", "/etc/passwd", "a/../b", "a\\b", "x\x00y", ".", "..", "", "sub/../../z"}
	good := []string{"file.bin", "sub/file.bin", "a/b/c.tar.gz", "data-1_2.txt"}
	for i := 0; i < total; i++ {
		if i%2 == 0 {
			p := bad[rng.Intn(len(bad))]
			if _, err := ValidateRelativeDestPath(p); err == nil {
				t.Fatalf("ValidateRelativeDestPath accepted bad path %q", p)
			}
		} else {
			p := good[rng.Intn(len(good))]
			if _, err := ValidateRelativeDestPath(p); err != nil {
				t.Fatalf("ValidateRelativeDestPath rejected good path %q: %v", p, err)
			}
		}
		checks++
	}
	t.Logf("TRANSFER_W4_CHECKS=%d", checks)
}
