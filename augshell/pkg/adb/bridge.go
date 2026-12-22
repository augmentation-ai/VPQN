// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"context"
	"io"
	"sync"
	"time"
)

// DrainGrace is how long a bridged stream may keep draining its other direction after one side finished.
const DrainGrace = 3 * time.Second

type closeWriter interface{ CloseWrite() error }

type writeDeadliner interface{ SetWriteDeadline(time.Time) error }

// halfClose sends EOF to the peer of c when c supports CloseWrite, and NEVER waits longer than grace for it. A
// stalled peer can block CloseWrite (a TLS close_notify is a write); an unbounded wait there kept the whole bridge,
// and the server's Close, alive forever.
func halfClose(c any, grace time.Duration) {
	if grace < 0 {
		grace = DrainGrace
	}
	cw, ok := c.(closeWriter)
	if !ok {
		return
	}
	if wd, ok := c.(writeDeadliner); ok {
		_ = wd.SetWriteDeadline(time.Now().Add(grace))
	}
	fin := make(chan struct{})
	go func() {
		_ = cw.CloseWrite()
		close(fin)
	}()
	select {
	case <-fin:
	case <-time.After(grace):
	}
}

// Bridge copies both directions between a and b. When one direction ends it half-closes the destination so the peer
// sees EOF (bounded by grace), gives the other direction at most grace to drain, then closes both. Both calls to
// Close happen exactly once, after the copies have stopped or the grace has run out, and Bridge always returns.
// It does not return before both copy goroutines are done unless they are stuck, in which case it returns after a
// further bounded wait (closing the conns is what unblocks them).
func Bridge(a, b io.ReadWriteCloser, grace time.Duration) {
	BridgeContext(context.Background(), a, b, grace)
}

// closeBounded closes c without ever waiting longer than grace: a write deadline is set first (so a TLS close_notify
// to a stalled peer gives up) and Close runs in its own goroutine.
func closeBounded(c io.Closer, grace time.Duration) {
	if c == nil {
		return
	}
	if grace < 0 {
		grace = DrainGrace
	}
	if wd, ok := c.(writeDeadliner); ok {
		_ = wd.SetWriteDeadline(time.Now().Add(grace))
	}
	fin := make(chan struct{})
	go func() {
		_ = c.Close()
		close(fin)
	}()
	select {
	case <-fin:
	case <-time.After(grace):
	}
}

// BridgeContext is Bridge plus cancellation: when ctx ends, both ends are closed at once (even if neither endpoint
// ever closed and both directions are idle) and the copies unblock. There is ONE close path (closeAll, called once at
// the end of the single flow below, for cancellation and for the normal end alike): the two Close calls run in
// parallel and each is bounded by grace, so each endpoint is closed exactly once. BridgeContext returns at most about
// 3*grace after ctx ends or the copies stall: up to grace for the second copy to drain, up to grace for the closes,
// up to grace for the final wait.
func BridgeContext(ctx context.Context, a, b io.ReadWriteCloser, grace time.Duration) {
	if ctx == nil {
		ctx = context.Background()
	}
	if a == nil || b == nil {
		if a != nil {
			closeBounded(a, DrainGrace)
		}
		if b != nil {
			closeBounded(b, DrainGrace)
		}
		return
	}
	if grace < 0 {
		grace = DrainGrace
	}
	closeAll := func() {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); closeBounded(a, grace) }()
		go func() { defer wg.Done(); closeBounded(b, grace) }()
		wg.Wait()
	}
	done := make(chan struct{}, 2)
	pump := func(dst, src io.ReadWriteCloser) {
		_, _ = io.Copy(dst, src)
		halfClose(dst, grace)
		done <- struct{}{}
	}
	go pump(b, a)
	go pump(a, b)
	finished := 0
	select {
	case <-done:
		finished = 1
		t := time.NewTimer(grace)
		select {
		case <-done:
			finished = 2
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
	case <-ctx.Done():
	}
	closeAll()
	for finished < 2 {
		t := time.NewTimer(grace)
		select {
		case <-done:
			finished++
			t.Stop()
		case <-t.C:
			return
		}
	}
}
