// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func w26MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW26FrameNilIORefused(t *testing.T) {
	checks := 0
	const iters = 2500
	for i := 0; i < iters; i++ {
		var err error
		if w26MustPanic(t, func() { err = writeFrame(nil, Request{Method: MethodWhoAmI}) }) {
			t.Fatalf("iter %d: writeFrame(nil, req) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: writeFrame(nil, req) returned nil error", i)
		}
		checks++

		var resp Response
		if w26MustPanic(t, func() { err = readFrame(nil, &resp) }) {
			t.Fatalf("iter %d: readFrame(nil, &resp) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: readFrame(nil, &resp) returned nil error", i)
		}
		checks++

		if w26MustPanic(t, func() { err = readFrameDeadline(nil, &resp, 50*time.Millisecond) }) {
			t.Fatalf("iter %d: readFrameDeadline(nil, &resp, timeout) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: readFrameDeadline(nil, &resp, timeout) returned nil error", i)
		}
		checks++

		var buf bytes.Buffer
		if w26MustPanic(t, func() { err = readFrameDeadline(&buf, nil, 50*time.Millisecond) }) {
			t.Fatalf("iter %d: readFrameDeadline(buf, nil, timeout) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: readFrameDeadline(buf, nil, timeout) returned nil error", i)
		}
		checks++
	}
	t.Logf("PROTO_FRAME_W26_CHECKS=%d", checks)
}

func TestW26ClientNilSafety(t *testing.T) {
	checks := 0
	const iters = 2000
	var nilCli *Client
	emptyCli := &Client{MaxRetries: 1, RetryDelay: time.Millisecond}
	var nilCtx context.Context

	for i := 0; i < iters; i++ {
		var err error
		if w26MustPanic(t, func() { _, err = nilCli.rpcOnce(nilCtx, "127.0.0.1:1", Request{Method: MethodWhoAmI}, false) }) {
			t.Fatalf("iter %d: nil Client.rpcOnce panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: nil Client.rpcOnce returned nil error", i)
		}
		checks++

		if w26MustPanic(t, func() { _, err = emptyCli.rpc(nilCtx, "127.0.0.1:1", Request{Method: MethodWhoAmI}) }) {
			t.Fatalf("iter %d: Client.rpc(nil ctx) panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: Client.rpc(nil ctx) returned nil error", i)
		}
		checks++

		if w26MustPanic(t, func() { nilCli.abortTransferSession(nilCtx, "127.0.0.1:1", Request{}.Token, "fs.put", "sess-1") }) {
			t.Fatalf("iter %d: abortTransferSession(nil ctx) panicked", i)
		}
		checks++

		if w26MustPanic(t, func() { _, err = nilCli.DialADB(nilCtx, "127.0.0.1:1", Request{}.Token, nil, "adb.logcat", "logcat", "") }) {
			t.Fatalf("iter %d: nil Client.DialADB panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: nil Client.DialADB returned nil error", i)
		}
		checks++

		if w26MustPanic(t, func() {
			_, _, err = nilCli.TransferFileParallel(nilCtx, "127.0.0.1:1", Request{}.Token, nil, "fs.put", "/nonexistent", "a.bin", 1024, 1, 0)
		}) {
			t.Fatalf("iter %d: nil Client.TransferFileParallel panicked", i)
		}
		if err == nil {
			t.Fatalf("iter %d: nil Client.TransferFileParallel returned nil error", i)
		}
		checks++
	}
	t.Logf("PROTO_CLIENT_W26_CHECKS=%d", checks)
}

func TestW26ServerNilAndMapSafety(t *testing.T) {
	checks := 0
	const iters = 2000
	var nilSrv *Server
	uninitSrv := &Server{}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	for i := 0; i < iters; i++ {
		if w26MustPanic(t, func() { _ = nilSrv.acquirePreAuth("127.0.0.1") }) {
			t.Fatalf("iter %d: nil Server.acquirePreAuth panicked", i)
		}
		checks++

		var ok bool
		if w26MustPanic(t, func() { ok = uninitSrv.acquirePreAuth("127.0.0.1") }) {
			t.Fatalf("iter %d: uninit Server.acquirePreAuth panicked on nil map", i)
		}
		if !ok {
			t.Fatalf("iter %d: uninit Server.acquirePreAuth should succeed on first slot", i)
		}
		uninitSrv.releasePreAuth("127.0.0.1")
		checks++

		if w26MustPanic(t, func() { nilSrv.releasePreAuth("127.0.0.1") }) {
			t.Fatalf("iter %d: nil Server.releasePreAuth panicked", i)
		}
		checks++

		var err error
		if w26MustPanic(t, func() { err = nilSrv.reply(c1, Response{OK: true}) }) {
			t.Fatalf("iter %d: nil Server.reply panicked", i)
		}
		if !errors.Is(err, context.Canceled) && err == nil {
			t.Fatalf("iter %d: nil Server.reply returned nil error", i)
		}
		checks++

		if w26MustPanic(t, func() {
			if setConnDeadline(nil, nil, time.Second) ||
				clearConnDeadline(nil, nil) ||
				setConnReadDeadline(nil, nil, time.Second) ||
				setConnWriteDeadline(nil, nil, time.Second) {
				t.Fatalf("iter %d: setConn*Deadline(nil, nil) must return false", i)
			}
		}) {
			t.Fatalf("iter %d: setConn*Deadline(nil, nil) panicked", i)
		}
		checks++
	}
	_ = io.Discard
	t.Logf("PROTO_SERVER_W26_CHECKS=%d", checks)
}
