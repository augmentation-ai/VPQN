// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

// Idle bridge at shutdown: neither the remote client nor the local adb server has closed or sent a byte. Server.Close
// must cancel the bridge and return (the grace timer of the half-close path never starts for an idle pair).
func TestServerCloseEndsAnIdleADBBridgeWhileNeitherEndpointHasClosed(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	ca, err := cert.NewCA("adb-bridge-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "device-bridge", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBLogcat})
	if err != nil {
		t.Fatal(err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-bridge-cli", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBLogcat})
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stuck, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stuck.Close()
	release := make(chan struct{})
	defer close(release)
	go func() {
		for {
			c, err := stuck.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c) // sees the daemon's half-close (EOF) but never closes its own side
				<-release
			}(c)
		}
	}()
	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID: "device-bridge", CA: ca, Rotator: srvRot, IssuerPub: issuerPub, NowFn: func() time.Time { return now },
		ADBOpaqueStream: true,
		ADBDialLocal: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", stuck.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := capability.Mint(issuerPriv, "operator", "node-bridge-cli", "device-bridge", []string{capability.ScopeADBLogcat}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	cli := &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "device-bridge"}
	conn, err := cli.DialADB(context.Background(), srv.Addr(), tok, nil, capability.ScopeADBLogcat, "logcat", "")
	if err != nil {
		t.Fatalf("DialADB: %v", err)
	}
	defer conn.Close() // the remote client stays connected and IDLE for the whole test; the local adb server too
	time.Sleep(300 * time.Millisecond)

	closed := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Server.Close hung on an idle bridged pair (RED before context-aware Bridge)")
	}
}
