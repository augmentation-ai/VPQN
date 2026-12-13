// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package transfer

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// ChunkStore.Get must open with O_NOFOLLOW|O_NONBLOCK and check IsRegular so a FIFO cannot hang the daemon.
func TestR11RedTransferFIFORefusedWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenChunkStore(filepath.Join(dir, "chunks"))
	if err != nil {
		t.Fatal(err)
	}
	h := strings.Repeat("a", 64)
	fifo := filepath.Join(dir, "chunks", h+".chunk")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := store.Get(h)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected FIFO chunk read refused")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("ChunkStore.Get blocked on a FIFO (missing O_NONBLOCK + IsRegular check)")
	}
}

// ChunkStore.Assemble must refuse symlinked parent directory (not only symlinked leaf).
func TestR11RedTransferAssembleParentSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	src := filepath.Join(dir, "in.bin")
	payload := []byte("parent-symlink-assemble-payload")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenChunkStore(filepath.Join(dir, "chunks"))
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := TransferParallel(src, store, 1, 1024, 0)
	if err != nil {
		t.Fatal(err)
	}
	outRoot := filepath.Join(dir, "out")
	if err := os.MkdirAll(outRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(outRoot, "esc")); err != nil {
		t.Fatal(err)
	}
	if err := store.Assemble(m, filepath.Join(outRoot, "esc", "pwned.bin")); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused on symlinked parent dir, got %v", err)
	}
}
