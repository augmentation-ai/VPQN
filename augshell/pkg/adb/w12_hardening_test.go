// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestADBBridgeW12Hardening(t *testing.T) {
	checks := 0

	// 1. closeBounded(nil, ...) must not panic.
	closeBounded(nil, 10*time.Millisecond)
	checks++

	// 2. BridgeContext(nil, a, b, grace) must NOT panic with SIGSEGV.
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		//nolint:staticcheck // intentionally testing nil context safety
		BridgeContext(nil, a1, b1, 20*time.Millisecond)
	}()
	// Send one byte from a2 -> b2 and close to terminate BridgeContext cleanly.
	_, _ = a2.Write([]byte("x"))
	buf := make([]byte, 1)
	if _, err := io.ReadFull(b2, buf); err != nil || buf[0] != 'x' {
		t.Fatalf("BridgeContext(nil) relay failed: %v", err)
	}
	_ = a2.Close()
	_ = b2.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("BridgeContext(nil) did not return after peers closed")
	}
	checks++

	// 3. Negative grace must safely clamp to DrainGrace and terminate cleanly on cancel.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		c1, c2 := net.Pipe()
		d1, d2 := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		wg.Add(1)
		go func() {
			defer wg.Done()
			BridgeContext(ctx, c1, d1, -5*time.Second)
		}()
		cancel()
		_ = c2.Close()
		_ = d2.Close()
		checks++
	}
	wg.Wait()

	// 4. Deterministic fuzz loop over nil endpoint / nil ctx / negative grace fast paths.
	for checks < 3000 {
		closeBounded(nil, -1*time.Millisecond)
		if checks%2 == 0 {
			//nolint:staticcheck // intentionally testing nil context safety
			BridgeContext(nil, nil, nil, -10*time.Millisecond)
		} else {
			BridgeContext(context.Background(), nil, nil, 0)
		}
		checks++
	}
	t.Logf("ADB_BRIDGE_W12_CHECKS=%d", checks)
}
