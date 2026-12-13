// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// LoopbackProxy.Close must cancel active idle bridged streams immediately via BridgeContext.
func TestR11RedADBProxyCloseEndsIdleBridge(t *testing.T) {
	remoteLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer remoteLn.Close()
	release := make(chan struct{})
	defer close(release)
	go func() {
		for {
			c, err := remoteLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
				<-release
			}(c)
		}
	}()

	proxy, err := StartLoopbackProxy("127.0.0.1:0", func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", remoteLn.Addr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	localConn, err := net.DialTimeout("tcp", proxy.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer localConn.Close()
	time.Sleep(150 * time.Millisecond)

	closed := make(chan struct{})
	go func() {
		_ = proxy.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("LoopbackProxy.Close hung on an idle bridged stream (Bridge instead of BridgeContext)")
	}
}
