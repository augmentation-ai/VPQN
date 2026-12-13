// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// VerifyChain must refuse non-regular files (such as a FIFO) without blocking.
func TestR11RedAuditVerifyChainRejectsFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "audit.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := VerifyChain(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected VerifyChain to refuse FIFO")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("VerifyChain blocked on FIFO (missing O_NONBLOCK + IsRegular check)")
	}
}
