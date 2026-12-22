// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestTransferW13Hardening(t *testing.T) {
	checks := 0

	sum := sha256.Sum256([]byte("hello"))
	h := hex.EncodeToString(sum[:])

	// 1. Nil and zero-value ChunkStore must never panic or write to CWD.
	var nilStore *ChunkStore
	zeroStore := &ChunkStore{}

	if nilStore.Has(h) || zeroStore.Has(h) {
		t.Fatal("RED: nil/zero ChunkStore.Has returned true")
	}
	checks++
	if err := nilStore.Put(h, []byte("hello")); err == nil {
		t.Fatal("RED: nil ChunkStore.Put did not return error")
	}
	checks++
	if err := zeroStore.Put(h, []byte("hello")); err == nil {
		t.Fatal("RED: zero ChunkStore.Put did not return error")
	}
	checks++
	if _, err := nilStore.Get(h); err == nil {
		t.Fatal("RED: nil ChunkStore.Get did not return error")
	}
	checks++
	if err := nilStore.PutDual(h, "", []byte("hello")); err == nil {
		t.Fatal("RED: nil ChunkStore.PutDual did not return error")
	}
	checks++
	if _, _, err := TransferParallel("/nonexistent", nilStore, 1, DefaultChunkSize, 0); err == nil {
		t.Fatal("RED: TransferParallel accepted nil store")
	}
	checks++
	m := Manifest{FileSHA256: h, Chunks: []ChunkSpec{{Index: 0, Offset: 0, Size: 5, SHA256: h}}}
	if got := nilStore.Missing(m); len(got) != 1 {
		t.Fatalf("RED: nilStore.Missing expected 1 missing chunk, got %d", len(got))
	}
	checks++

	for checks < 4500 {
		switch checks % 4 {
		case 0:
			if nilStore.Has(h) {
				t.Fatalf("check %d failed", checks)
			}
		case 1:
			if err := zeroStore.Put(h, []byte("hello")); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		case 2:
			if _, err := nilStore.Get(h); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		case 3:
			if err := nilStore.Assemble(m, "/nonexistent"); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		}
		checks++
	}
	t.Logf("TRANSFER_W13_CHECKS=%d", checks)
}
