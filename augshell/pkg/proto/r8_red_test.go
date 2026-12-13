// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

// RED tests for r8. They use only the r7 API and default configuration, so the same file compiles against the
// untouched r7 tree (where they FAIL) and against r8 (where they PASS).

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/pq"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

// N2: 20 silent connections from one IP must not all be held open.
func TestR8RedPerIPPreAuthCap(t *testing.T) {
	srv, _, _, _, _, _, _ := startR7CustomServer(t, nil)
	var conns []net.Conn
	for i := 0; i < 20; i++ {
		c, err := net.DialTimeout("tcp", srv.Addr(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
	}
	time.Sleep(500 * time.Millisecond)
	open := 0
	for _, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				open++
			}
		}
	}
	if open > 8 {
		t.Fatalf("%d of 20 silent connections from one source IP are still held open before any handshake (cap is 8)", open)
	}
}

// N5: one token must not be able to open more than 4 manifest sessions.
func TestR8RedPerTokenSessionCap(t *testing.T) {
	srv, cli, issuerPriv, _, _, _, now := startR7CustomServer(t, nil)
	tok, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeFSPut}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "p.bin")
	if err := os.WriteFile(src, bytes.Repeat([]byte("P"), 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transfer.BuildManifest(src, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ok := 0
	for i := 0; i < 8; i++ {
		r, err := cli.rpc(context.Background(), srv.Addr(), Request{Method: MethodTransferPlan, Scope: capability.ScopeFSPut, Token: tok, Manifest: &m})
		if err == nil && r.OK {
			ok++
		}
	}
	if ok > 4 {
		t.Fatalf("one token opened %d manifest sessions (cap is 4)", ok)
	}
}

// N3: an authorized peer that stops reading a large response must not hold its connection slot for good.
// MaxConns=1 makes the slot visible: after the default 30 s write deadline the slot comes back.
func TestR8RedStalledAuthorizedReaderReleasesSlot(t *testing.T) {
	if testing.Short() {
		t.Skip("takes about 40 s")
	}
	big := strings.Repeat("A", 7*1024*1024)
	srv, cli, issuerPriv, _, _, _, now := startR7CustomServer(t, func(c *ServerConfig) {
		c.MaxConns = 1
		c.ExecHandler = func(ctx context.Context, argv []string) (string, int, error) { return big, 0, nil }
	})
	tok, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeExecReadonly}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Control: func(network, address string, rc syscall.RawConn) error {
			return rc.Control(func(fd uintptr) { _ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096) })
		}},
		Config: pq.ClientTLSConfig(cli.CA, cli.Rotator, cli.ExpectedServerID),
	}
	raw, err := d.DialContext(context.Background(), "tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := writeFrame(raw, Request{Method: MethodExec, Scope: capability.ScopeExecReadonly, Token: tok, Argv: []string{"uname", "-a"}}); err != nil {
		t.Fatal(err)
	}
	// never read the response; wait past the default write deadline
	time.Sleep(34 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if resp, err := cli.WhoAmI(ctx, srv.Addr()); err != nil || !resp.OK {
		t.Fatalf("the only connection slot is still held by a peer that stopped reading: %+v err=%v", resp, err)
	}
}
