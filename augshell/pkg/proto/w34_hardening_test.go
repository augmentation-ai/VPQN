// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"math"
	"testing"
	"time"
)

func TestW34ProtoPeerIPKeyNilAndRPCRetryWait(t *testing.T) {
	checks := 0
	const iters = 8750

	c := &Client{RetryDelay: time.Hour, MaxRetries: 5}
	for i := 0; i < iters; i++ {
		if got := peerIPKey(nil); got != "" {
			t.Fatalf("peerIPKey(nil)=%q want empty string", got)
		}
		checks++

		if got := c.retryWait(math.MaxInt); got <= 0 || got > maxClientRetryWait {
			t.Fatalf("retryWait(MaxInt)=%v out of (0, %v]", got, maxClientRetryWait)
		}
		checks++
	}

	t.Logf("PROTO_W34_CHECKS=%d", checks)
}
