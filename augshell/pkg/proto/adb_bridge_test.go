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

// The daemon side of an ADB stream had the same shape as the client hang: when the remote client disconnected, the
// copy to the local adb server ended, but the copy back never did because the local adb server (here: a socket that
// never closes) stayed open, so the handler and Server.Close waited forever. The bounded Bridge must end it.
func TestADBServerHandlerEndsWhenClientClosesAndLocalADBStaysOpen(t *testing.T) {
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
	_ = conn.Close() // client goes away; the local adb server does not

	closed := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(15 * time.Second):
		t.Fatal("server handler never ended after the client closed (RED before the bounded Bridge)")
	}
}
