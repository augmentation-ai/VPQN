// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/blake3"
)

func TestDualBLAKE3AndSHA256ManifestAndVerification(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "payload.bin")
	// 3 repeated chunks + 1 unique tail chunk.
	block := bytes.Repeat([]byte("augshell-blake3-delta-"), 200) // 4400 bytes
	payload := append(bytes.Repeat(block, 3), []byte("tail-unique-bytes-2026")...)
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := BuildManifest(src, len(block))
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	if m.FileBLAKE3 != blake3.Sum256Hex(payload) {
		t.Fatalf("FileBLAKE3 mismatch: got %s want %s", m.FileBLAKE3, blake3.Sum256Hex(payload))
	}
	if len(m.Chunks) != 4 {
		t.Fatalf("expected 4 chunks, got %d", len(m.Chunks))
	}
	if m.Chunks[0].BLAKE3 != m.Chunks[1].BLAKE3 || m.Chunks[1].BLAKE3 != m.Chunks[2].BLAKE3 {
		t.Fatalf("identical chunks should have identical BLAKE3 digests")
	}

	store, err := OpenChunkStore(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	// PutDual rejects mismatched BLAKE3 even when SHA-256 is valid.
	badB3 := strings.Repeat("0", 64)
	if err := store.PutDual(m.Chunks[0].SHA256, badB3, block); !errors.Is(err, ErrBadBlake3Hash) {
		t.Fatalf("PutDual bad BLAKE3 expected ErrBadBlake3Hash, got %v", err)
	}
	if err := store.PutDual(m.Chunks[0].SHA256, m.Chunks[0].BLAKE3, block); err != nil {
		t.Fatalf("PutDual valid chunk 0: %v", err)
	}
	if err := store.PutDual(m.Chunks[3].SHA256, m.Chunks[3].BLAKE3, payload[3*len(block):]); err != nil {
		t.Fatalf("PutDual valid chunk 3: %v", err)
	}

	// Assemble fails if manifest FileBLAKE3 is tampered.
	tampered := m
	tampered.FileBLAKE3 = strings.Repeat("f", 64)
	if err := store.Assemble(tampered, filepath.Join(dir, "bad.bin")); !errors.Is(err, ErrBadBlake3Hash) {
		t.Fatalf("Assemble tampered FileBLAKE3 expected ErrBadBlake3Hash, got %v", err)
	}

	// Strict dual mode refuses manifests with empty FileBLAKE3 or empty chunk BLAKE3.
	noFileB3 := m
	noFileB3.FileBLAKE3 = ""
	if err := store.AssembleStrict(noFileB3, filepath.Join(dir, "nofb3.bin")); !errors.Is(err, ErrMissingBLAKE3) {
		t.Fatalf("AssembleStrict missing FileBLAKE3 expected ErrMissingBLAKE3, got %v", err)
	}
	noChunkB3 := m
	noChunkB3.Chunks = append([]ChunkSpec(nil), m.Chunks...)
	noChunkB3.Chunks[0].BLAKE3 = ""
	if err := store.AssembleStrict(noChunkB3, filepath.Join(dir, "nocb3.bin")); !errors.Is(err, ErrMissingBLAKE3) {
		t.Fatalf("AssembleStrict missing chunk BLAKE3 expected ErrMissingBLAKE3, got %v", err)
	}

	// Valid dual-verified AssembleStrict succeeds byte-exact.
	dst := filepath.Join(dir, "assembled.bin")
	if err := store.AssembleStrict(m, dst); err != nil {
		t.Fatalf("AssembleStrict valid: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("assembled payload mismatch")
	}
}
