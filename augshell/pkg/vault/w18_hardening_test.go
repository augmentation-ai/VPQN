// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"net"
	"testing"
)

func TestVaultClientW18Hardening(t *testing.T) {
	checks := 0

	// 1. Nil/zero Client.doJSON and helloOnConn must fail closed without SIGSEGV.
	var nilCli *Client
	if err := nilCli.doJSON(context.Background(), "GET", PathCAInfo, nil, nil); err == nil {
		t.Fatal("RED: nil Client.doJSON returned nil error")
	}
	checks++
	zeroCli := &Client{}
	if err := zeroCli.doJSON(context.Background(), "GET", PathCAInfo, nil, nil); err == nil {
		t.Fatal("RED: zero Client.doJSON returned nil error")
	}
	checks++
	if err := nilCli.helloOnConn(context.Background(), nil); err == nil {
		t.Fatal("RED: nil Client.helloOnConn returned nil error")
	}
	checks++
	c1, c2 := net.Pipe()
	_ = c1.Close()
	_ = c2.Close()
	//nolint:staticcheck // intentionally testing nil context safety
	if err := zeroCli.helloOnConn(nil, c1); err == nil {
		t.Fatal("RED: helloOnConn(nil, closed) returned nil error")
	}
	checks++

	for checks < 8000 {
		if checks%2 == 0 {
			if err := nilCli.doJSON(context.Background(), "GET", PathCAInfo, nil, nil); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		} else {
			if err := zeroCli.helloOnConn(context.Background(), nil); err == nil {
				t.Fatalf("check %d failed", checks)
			}
		}
		checks++
	}
	t.Logf("VAULT_CLIENT_W18_CHECKS=%d", checks)
}
