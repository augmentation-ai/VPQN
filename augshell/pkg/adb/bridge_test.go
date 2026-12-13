// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// RED before Bridge: the remote->local copy blocked forever when the client closed first and the remote stayed open.
func TestBridgeEndsWhenOneSideClosesAndTheOtherStaysOpen(t *testing.T) {
	localSide, local := net.Pipe()
	remote, remoteSide := net.Pipe()
	defer remoteSide.Close()
	done := make(chan struct{})
	go func() {
		Bridge(local, remote, 300*time.Millisecond)
		close(done)
	}()
	_ = localSide.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Bridge did not return after one side closed and the other stayed open")
	}
}

func TestBridgeDrainsAReplyAfterHalfClose(t *testing.T) {
	a, aPeer := tcpPair(t)
	b, bPeer := tcpPair(t)
	done := make(chan struct{})
	go func() {
		Bridge(a, b, 3*time.Second)
		close(done)
	}()
	go func() {
		got, _ := io.ReadAll(bPeer)
		_, _ = bPeer.Write(append([]byte("echo:"), got...))
		_ = bPeer.Close()
	}()
	if _, err := aPeer.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = aPeer.(*net.TCPConn).CloseWrite()
	reply, err := io.ReadAll(aPeer)
	if err != nil || string(reply) != "echo:ping" {
		t.Fatalf("reply after half-close: %q err=%v", reply, err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Bridge did not finish after both directions ended")
	}
}

// stuckConn is a conn whose CloseWrite blocks until Close, as a TLS close_notify does against a stalled peer.
type stuckConn struct {
	net.Conn
	released chan struct{}
	once     sync.Once
}

func newStuck(c net.Conn) *stuckConn { return &stuckConn{Conn: c, released: make(chan struct{})} }

func (s *stuckConn) CloseWrite() error {
	<-s.released
	return nil
}

func (s *stuckConn) Close() error {
	s.once.Do(func() { close(s.released) })
	return s.Conn.Close()
}

// noCloseWrite hides CloseWrite so the grace timer is the only way out.
type noCloseWrite struct{ net.Conn }

func TestBridgeReturnsWhenCloseWriteBlocks(t *testing.T) {
	peerA, a := net.Pipe()
	b, peerB := net.Pipe()
	sa, sb := newStuck(a), newStuck(b)
	done := make(chan struct{})
	start := time.Now()
	go func() {
		Bridge(sa, sb, 200*time.Millisecond)
		close(done)
	}()
	_ = peerA.Close()
	_ = peerB.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("Bridge hung on a blocking CloseWrite (RED before the bounded half-close)")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("bounded wait too long: %v", d)
	}
}

func TestBridgeReturnsWhenNeitherConnCanCloseWrite(t *testing.T) {
	peerA, a := net.Pipe()
	b, peerB := net.Pipe()
	defer peerB.Close()
	done := make(chan struct{})
	go func() {
		Bridge(noCloseWrite{a}, noCloseWrite{b}, 200*time.Millisecond)
		close(done)
	}()
	_ = peerA.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Bridge did not return without CloseWrite support")
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acc := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		acc <- c
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return <-acc, c
}
