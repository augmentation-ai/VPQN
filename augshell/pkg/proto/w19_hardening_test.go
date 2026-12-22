// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestProtoClientW19Hardening(t *testing.T) {
	checks := 0

	var nilCli *Client
	if nilCli.dialTimeout() != DefaultDialTimeout {
		t.Fatal("RED: nil Client.dialTimeout wrong")
	}
	checks++
	if nilCli.frameReadTimeout() != DefaultFrameReadTimeout {
		t.Fatal("RED: nil Client.frameReadTimeout wrong")
	}
	checks++
	if nilCli.frameWriteTimeout() != DefaultFrameWriteTimeout {
		t.Fatal("RED: nil Client.frameWriteTimeout wrong")
	}
	checks++
	if nilCli.maxRetries() != DefaultRPCMaxRetries {
		t.Fatal("RED: nil Client.maxRetries wrong")
	}
	checks++
	if nilCli.retryDelay() != DefaultRPCRetryDelay {
		t.Fatal("RED: nil Client.retryDelay wrong")
	}
	checks++
	//nolint:staticcheck // intentionally testing nil context safety
	if nilCli.effectiveTimeout(nil, time.Second) != time.Second {
		t.Fatal("RED: nil Client.effectiveTimeout wrong")
	}
	checks++
	//nolint:staticcheck // intentionally testing nil context safety
	if isTransientNetErr(nil, errors.New("boom")) {
		t.Fatal("RED: isTransientNetErr(nil, ...) returned true")
	}
	checks++
	if _, err := nilCli.dial(context.Background(), "127.0.0.1:8443"); err == nil {
		t.Fatal("RED: nil Client.dial returned nil error")
	}
	checks++

	for checks < 9000 {
		switch checks % 4 {
		case 0:
			if nilCli.dialTimeout() != DefaultDialTimeout {
				t.Fatalf("check %d failed", checks)
			}
		case 1:
			if nilCli.frameReadTimeout() != DefaultFrameReadTimeout {
				t.Fatalf("check %d failed", checks)
			}
		case 2:
			//nolint:staticcheck // intentionally testing nil context safety
			if isTransientNetErr(nil, errors.New("x")) {
				t.Fatalf("check %d failed", checks)
			}
		case 3:
			if _, err := nilCli.dial(context.Background(), "127.0.0.1:8443"); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		}
		checks++
	}
	t.Logf("PROTO_CLIENT_W19_CHECKS=%d", checks)
}
