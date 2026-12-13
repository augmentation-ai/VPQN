// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"context"
	"testing"
	"time"
)

// BridgeContext must end an IDLE pair (nothing sent, nothing closed) as soon as ctx is cancelled, closing both ends.
func TestBridgeContextCancelEndsAnIdlePair(t *testing.T) {
	a1, a2 := tcpPair(t)
	b1, b2 := tcpPair(t)
	defer a2.Close()
	defer b2.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { BridgeContext(ctx, a1, b1, DrainGrace); close(done) }()
	select {
	case <-done:
		t.Fatal("bridge ended with no cancel")
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("BridgeContext did not return after cancel on an idle pair")
	}
	_ = a2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := a2.Read(make([]byte, 1)); err == nil {
		t.Fatal("far end of a still open: the bridge did not close its ends on cancel")
	}
}

// A context that is already done closes both ends at once.
func TestBridgeContextAlreadyCancelled(t *testing.T) {
	a1, a2 := tcpPair(t)
	b1, b2 := tcpPair(t)
	defer a2.Close()
	defer b2.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { BridgeContext(ctx, a1, b1, DrainGrace); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("BridgeContext with a cancelled ctx did not return")
	}
}
