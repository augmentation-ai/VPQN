// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

func startPlainServer(t *testing.T) (*Server, *Client) {
	t.Helper()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	ca, err := cert.NewCA("r6-idle-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "node-idle-srv", 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatal(err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-idle-cli", 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := StartServer("127.0.0.1:0", ServerConfig{NodeID: "node-idle-srv", CA: ca, Rotator: srvRot, IssuerPub: pub, NowFn: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return srv, &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "node-idle-srv"}
}

func closeWithin(srv *Server, d time.Duration) bool {
	done := make(chan struct{})
	go func() { _ = srv.Close(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// A client that finished the PQ-mTLS handshake and then sent nothing, or only part of a frame, must not keep
// Server.Close waiting for ever; the server also ends that connection.
func TestServerCloseEndsAConnectionThatIsIdleAfterTheHandshake(t *testing.T) {
	for _, c := range []struct {
		name string
		send []byte
	}{
		{"no byte after the handshake", nil},
		{"two bytes of the length prefix", []byte{0, 0}},
		{"a length prefix and part of the body", []byte{0, 0, 0, 200, '{', '"'}},
	} {
		srv, cli := startPlainServer(t)
		conn, err := cli.dial(context.Background(), srv.Addr())
		if err != nil {
			t.Fatalf("%s: dial: %v", c.name, err)
		}
		if len(c.send) > 0 {
			if _, err := conn.Write(c.send); err != nil {
				t.Fatalf("%s: write: %v", c.name, err)
			}
		}
		time.Sleep(200 * time.Millisecond)
		if !closeWithin(srv, 5*time.Second) {
			t.Errorf("%s: Server.Close did not return within 5s", c.name)
			_ = conn.Close()
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Errorf("%s: the client connection is still open after Server.Close", c.name)
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Errorf("%s: the server left the connection open (client read timed out)", c.name)
		}
		_ = conn.Close()
	}
}

// Control: a normal request still completes, and Close then returns at once.
func TestServerStillServesARequestBeforeClose(t *testing.T) {
	srv, cli := startPlainServer(t)
	resp, err := cli.WhoAmI(context.Background(), srv.Addr())
	if err != nil || !resp.OK || resp.PeerNodeID != "node-idle-cli" {
		t.Fatalf("WhoAmI: %+v %v", resp, err)
	}
	if !closeWithin(srv, 5*time.Second) {
		t.Fatal("Server.Close did not return within 5s")
	}
}
