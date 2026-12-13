// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// slowCloser is an endpoint whose Close blocks (a TLS close_notify to a stalled peer) and counts its calls.
type slowCloser struct {
	net.Conn
	closes  atomic.Int32
	release chan struct{}
}

func (s *slowCloser) Close() error {
	s.closes.Add(1)
	<-s.release
	return s.Conn.Close()
}

// Cancellation must return within the documented bound (3 x grace) even when an endpoint's Close blocks, and each
// endpoint is closed exactly once (one close path for the cancel watcher and the normal end).
func TestBridgeContextReturnsWithinTheBoundWhenCloseBlocks(t *testing.T) {
	const grace = 200 * time.Millisecond
	a1, a2 := tcpPair(t)
	b1, b2 := tcpPair(t)
	defer a2.Close()
	defer b2.Close()
	rel := make(chan struct{})
	defer close(rel)
	sa := &slowCloser{Conn: a1, release: rel}
	sb := &slowCloser{Conn: b1, release: rel}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { BridgeContext(ctx, sa, sb, grace); close(done) }()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	cancel()
	select {
	case <-done:
		if d := time.Since(start); d > 3*grace+400*time.Millisecond {
			t.Fatalf("returned after %v, bound is 3 x %v", d, grace)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("BridgeContext never returned although an endpoint's Close blocks")
	}
	time.Sleep(300 * time.Millisecond)
	if sa.closes.Load() != 1 || sb.closes.Load() != 1 {
		t.Fatalf("Close calls a=%d b=%d, want exactly 1 each", sa.closes.Load(), sb.closes.Load())
	}
}

// Without cancellation the normal end also closes each endpoint exactly once.
func TestBridgeClosesEachEndpointExactlyOnce(t *testing.T) {
	const grace = 200 * time.Millisecond
	a1, a2 := tcpPair(t)
	b1, b2 := tcpPair(t)
	defer b2.Close()
	rel := make(chan struct{})
	close(rel)
	sa := &slowCloser{Conn: a1, release: rel}
	sb := &slowCloser{Conn: b1, release: rel}
	done := make(chan struct{})
	go func() { Bridge(sa, sb, grace); close(done) }()
	_ = a2.Close() // one side finishes; the other stays open
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Bridge did not end")
	}
	if sa.closes.Load() != 1 || sb.closes.Load() != 1 {
		t.Fatalf("Close calls a=%d b=%d, want exactly 1 each", sa.closes.Load(), sb.closes.Load())
	}
}

// lagReader reports the end of its Read only after a delay (a read that unwinds slowly once Close releases it).
type lagReader struct {
	net.Conn
	ended atomic.Bool
}

func (l *lagReader) Read(p []byte) (int, error) {
	n, err := l.Conn.Read(p)
	if err != nil {
		time.Sleep(80 * time.Millisecond)
		l.ended.Store(true)
	}
	return n, err
}

// BridgeContext does not return while a copy it started is still unwinding and within the grace: after it returns,
// the copy of the closed endpoint has ended.
func TestBridgeContextWaitsForTheCopiesToUnwind(t *testing.T) {
	const grace = 600 * time.Millisecond
	a1, a2 := tcpPair(t)
	b1, b2 := tcpPair(t)
	defer a2.Close()
	defer b2.Close()
	la := &lagReader{Conn: a1}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { BridgeContext(ctx, la, b1, grace); close(done) }()
	time.Sleep(150 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("BridgeContext never returned")
	}
	if !la.ended.Load() {
		t.Fatal("BridgeContext returned while the copy of the closed endpoint was still unwinding")
	}
}
