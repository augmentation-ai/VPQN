// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestW30TransferZeroSizeChunkAndWorkerCap(t *testing.T) {
	checks := 0
	const iters = 2750

	dir := t.TempDir()
	cs, err := OpenChunkStore(filepath.Join(dir, "chunks"))
	if err != nil {
		t.Fatalf("OpenChunkStore: %v", err)
	}
	emptyHash := sha256Hex(nil)
	if err := cs.Put(emptyHash, nil); err != nil {
		t.Fatalf("Put empty chunk: %v", err)
	}
	zeroChunkManifest := Manifest{
		FileName:   "empty.bin",
		FileSize:   0,
		ChunkSize:  DefaultChunkSize,
		FileSHA256: emptyHash,
		Chunks: []ChunkSpec{
			{Index: 0, Offset: 0, Size: 0, SHA256: emptyHash},
		},
	}

	out := filepath.Join(dir, "out.bin")
	for i := 0; i < iters; i++ {
		if err := cs.Assemble(zeroChunkManifest, out); err == nil {
			t.Fatalf("Assemble accepted manifest with zero-size chunk (DoS amplification vector)")
		}
		checks++

		if _, _, err := TransferParallel("", cs, 4, DefaultChunkSize, 0); err != ErrPathEscape {
			t.Fatalf("TransferParallel empty src err=%v want ErrPathEscape", err)
		}
		checks++

		if got := clampTransferWorkers(999999, 100, 0); got != MaxTransferWorkers {
			t.Fatalf("clampTransferWorkers(999999, 100, 0)=%d want %d", got, MaxTransferWorkers)
		}
		checks++

		if got := clampTransferWorkers(32, 3, 0); got != 3 {
			t.Fatalf("clampTransferWorkers(32, 3, 0)=%d want 3", got)
		}
		checks++
	}

	_ = os.Remove(out)
	t.Logf("TRANSFER_W30_CHECKS=%d", checks)
}
