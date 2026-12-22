// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"context"
	"errors"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

func TestW34ProtoTransferParallelEarlyValidation(t *testing.T) {
	checks := 0
	const iters = 4375

	c := &Client{}
	var tok capability.Token
	for i := 0; i < iters; i++ {
		if _, _, err := c.TransferFileParallel(context.Background(), "127.0.0.1:8443", tok, nil, capability.ScopeFSPut, "/nonexistent-src", "../escape", transfer.DefaultChunkSize, 1, 0); !errors.Is(err, ErrUnsafeDestPath) {
			t.Fatalf("TransferFileParallel traversal dest err=%v want ErrUnsafeDestPath", err)
		}
		checks++

		if _, _, err := c.TransferFileParallel(context.Background(), "127.0.0.1:8443", tok, nil, capability.ScopeFSPut, "/nonexistent-src", "ok\x01name", transfer.DefaultChunkSize, 1, 0); !errors.Is(err, ErrUnsafeDestPath) {
			t.Fatalf("TransferFileParallel ctrl dest err=%v want ErrUnsafeDestPath", err)
		}
		checks++

		if _, _, err := c.TransferFileParallel(context.Background(), "", tok, nil, capability.ScopeFSPut, "/nonexistent-src", "ok.bin", transfer.DefaultChunkSize, 1, 0); err == nil || err == ErrUnsafeDestPath {
			t.Fatalf("TransferFileParallel empty addr err=%v", err)
		}
		checks++

		if _, _, err := c.TransferFileParallel(context.Background(), "127.0.0.1:8443\x01", tok, nil, capability.ScopeFSPut, "/nonexistent-src", "ok.bin", transfer.DefaultChunkSize, 1, 0); err == nil {
			t.Fatalf("TransferFileParallel ctrl addr accepted")
		}
		checks++
	}

	t.Logf("PROTO_TRANSFER_W34_CHECKS=%d", checks)
}
