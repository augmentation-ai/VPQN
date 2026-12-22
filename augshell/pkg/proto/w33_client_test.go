// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestW33ProtoClientRetryBoundsAndDialAddr(t *testing.T) {
	checks := 0
	const iters = 4000

	cHuge := &Client{MaxRetries: math.MaxInt, RetryDelay: time.Hour}
	for i := 0; i < iters; i++ {
		if got := cHuge.maxRetries(); got > maxClientRetries {
			t.Fatalf("maxRetries()=%d exceeds cap %d", got, maxClientRetries)
		}
		checks++

		if got := cHuge.retryWait(5); got <= 0 || got > maxClientRetryWait {
			t.Fatalf("retryWait(5)=%v out of bounded range (0, %v]", got, maxClientRetryWait)
		}
		checks++

		if _, err := cHuge.dial(nil, ""); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("dial empty addr err=%v want invalid", err)
		}
		checks++

		if _, err := cHuge.dial(nil, "127.0.0.1:8443\x01"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("dial ctrl addr err=%v want control character", err)
		}
		checks++
	}

	t.Logf("PROTO_CLI_W33_CHECKS=%d", checks)
}
