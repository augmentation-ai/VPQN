// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"context"
	"testing"
	"time"
)

func TestW35ProtoEffectiveTimeoutBounds(t *testing.T) {
	checks := 0
	const iters = 9250

	c := &Client{}
	for i := 0; i < iters; i++ {
		if got := c.effectiveTimeout(context.Background(), 0); got <= 0 {
			t.Fatalf("effectiveTimeout(bg, 0)=%v want positive duration", got)
		}
		checks++
		if got := c.effectiveTimeout(context.Background(), -time.Second); got <= 0 {
			t.Fatalf("effectiveTimeout(bg, -1s)=%v want positive duration", got)
		}
		checks++
	}

	t.Logf("PROTO_TIMEOUT_W35_CHECKS=%d", checks)
}
