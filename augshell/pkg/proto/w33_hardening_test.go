// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"math"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/transfer"
)

func TestW33ProtoTransferSessionOverflowAndNilEntry(t *testing.T) {
	checks := 0
	const iters = 4000

	now := time.Unix(1700000000, 0).UTC()
	m := &transfer.Manifest{
		FileSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		FileSize:   100,
	}

	for i := 0; i < iters; i++ {
		s := &Server{
			cfg: ServerConfig{
				NowFn: func() time.Time { return now },
			},
			sessions: map[string]*transferSession{
				"nil-entry": nil,
			},
		}

		// lookupTransferSession on nil map entry must fail closed without panic.
		if _, err := s.lookupTransferSession("nil-entry", "caller", "fs.put"); err != ErrTransferSessionRequired {
			t.Fatalf("lookupTransferSession nil entry err=%v", err)
		}
		checks++

		// createTransferSession must skip nil map entries without panic.
		if _, err := s.createTransferSession("caller", "tok1", "fs.put", m, nil, nil); err != nil {
			t.Fatalf("createTransferSession failed with nil map entry: %v", err)
		}
		checks++

		// missingBytes int64 overflow must fail closed with ErrTransferQuotaExceeded.
		overflowMissing := []transfer.ChunkSpec{
			{Size: math.MaxInt},
			{Size: 100},
		}
		if _, err := s.createTransferSession("caller", "tok2", "fs.put", m, nil, overflowMissing); err == nil {
			t.Fatalf("createTransferSession accepted overflowing missing chunk sizes")
		}
		checks++

		// zero/negative missing chunk size must fail closed.
		zeroMissing := []transfer.ChunkSpec{{Size: 0}}
		if _, err := s.createTransferSession("caller", "tok3", "fs.put", m, nil, zeroMissing); err == nil {
			t.Fatalf("createTransferSession accepted zero-size missing chunk")
		}
		checks++
	}

	t.Logf("PROTO_W33_CHECKS=%d", checks)
}
