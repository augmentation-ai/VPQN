// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestChunkedDeltaDedupeResumeAndAssemble(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "payload.bin")

	// Build a 10-chunk payload (chunkSize=4096) with 4 repeated identical blocks
	// and 6 unique blocks to verify both intra-file dedupe and flate compression.
	const chunkSize = 4096
	repeated := bytes.Repeat([]byte("AUGSHELL-DELTA-DEDUPE-BLOCK-0123"), chunkSize/32)
	var payload bytes.Buffer
	for i := 0; i < 4; i++ {
		payload.Write(repeated)
	}
	for i := 0; i < 6; i++ {
		blk := make([]byte, chunkSize)
		if _, err := rand.Read(blk[:512]); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		copy(blk[512:], bytes.Repeat([]byte{byte('A' + i)}, chunkSize-512))
		payload.Write(blk)
	}
	if err := os.WriteFile(src, payload.Bytes(), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	store, err := OpenChunkStore(filepath.Join(dir, "chunks"))
	if err != nil {
		t.Fatalf("OpenChunkStore: %v", err)
	}

	// Pass 1: interrupt after 3 unique chunks to simulate mid-transfer drop.
	m1, s1, err := TransferParallel(src, store, 4, chunkSize, 3)
	if !errors.Is(err, ErrTransferInterrupted) {
		t.Fatalf("expected ErrTransferInterrupted, got %v", err)
	}
	if s1.TotalChunks != 10 || s1.UniqueChunks != 7 {
		t.Fatalf("unexpected chunk counts: %+v", s1)
	}
	if s1.ChunksTransferred != 3 || s1.ChunksDeduplicated != 3 {
		t.Fatalf("unexpected pass1 stats: %+v", s1)
	}
	if s1.BytesCompressed >= s1.BytesRaw {
		t.Fatalf("expected flate compression savings, raw=%d comp=%d", s1.BytesRaw, s1.BytesCompressed)
	}

	// Pass 2: resume with 4 parallel workers -- must transfer ONLY the 4 remaining chunks.
	m2, s2, err := TransferParallel(src, store, 4, chunkSize, 0)
	if err != nil {
		t.Fatalf("resume TransferParallel: %v", err)
	}
	if !s2.Resumed {
		t.Fatalf("expected Resumed=true on pass 2")
	}
	if s2.ChunksTransferred != 4 || s2.ChunksDeduplicated != 6 {
		t.Fatalf("expected 4 remaining + 6 deduped on resume, got %+v", s2)
	}
	if m1.FileSHA256 != m2.FileSHA256 {
		t.Fatalf("manifest hash mismatch across passes")
	}

	// Assemble and verify byte-exact equality.
	dst := filepath.Join(dir, "out", "payload.bin")
	if err := store.Assemble(m2, dst); err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("ReadFile dst: %v", err)
	}
	if !bytes.Equal(got, payload.Bytes()) {
		t.Fatalf("assembled payload does not match original")
	}

	// Pass 3: full re-transfer must send 0 chunks (100% deduplicated).
	_, s3, err := TransferParallel(src, store, 4, chunkSize, 0)
	if err != nil {
		t.Fatalf("pass3 TransferParallel: %v", err)
	}
	if s3.ChunksTransferred != 0 || s3.ChunksDeduplicated != 10 {
		t.Fatalf("expected 0 transferred / 10 deduped on pass3, got %+v", s3)
	}
}

func TestTransferRejectsHashMismatchSymlinkAndZipBomb(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenChunkStore(filepath.Join(dir, "chunks"))
	if err != nil {
		t.Fatalf("OpenChunkStore: %v", err)
	}
	badHash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := store.Put(badHash, []byte("tampered")); !errors.Is(err, ErrBadChunkHash) {
		t.Fatalf("expected ErrBadChunkHash, got %v", err)
	}

	// Symlink source must be refused.
	realFile := filepath.Join(dir, "real.bin")
	if err := os.WriteFile(realFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	linkFile := filepath.Join(dir, "link.bin")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := BuildManifest(linkFile, 1024); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused on symlink source, got %v", err)
	}

	// Bounded decompression must refuse oversized payloads.
	big := bytes.Repeat([]byte("Z"), 65536)
	comp, err := CompressChunk(big)
	if err != nil {
		t.Fatalf("CompressChunk: %v", err)
	}
	if _, err := DecompressChunk(comp, 4096); !errors.Is(err, ErrDecompressOverflow) {
		t.Fatalf("expected ErrDecompressOverflow, got %v", err)
	}
}
