// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

// The kernel's answer for who listens on an AF_UNIX connection is checked on EVERY new connection. The answer is
// swapped to a foreign uid here (there is one uid in the sandbox).
func TestUnixPeerUIDIsCheckedOnEveryNewConnection(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root peers are always accepted")
	}
	dir, err := os.MkdirTemp("", "v4p")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	startR3Unix(t, sock)
	cl, err := NewUnixClient(sock, tokCarol)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.FetchCAInfo(context.Background()); err != nil {
		t.Fatalf("own-uid peer refused: %v", err)
	}
	// the real value is read from the kernel for a real connection
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := peerUID(c)
	_ = c.Close()
	if err != nil || uid != os.Geteuid() {
		t.Fatalf("peerUID=%d err=%v want %d", uid, err, os.Geteuid())
	}
	cl.httpClient.CloseIdleConnections()
	orig := peerUIDFn
	peerUIDFn = func(net.Conn) (int, error) { return os.Geteuid() + 4242, nil }
	defer func() { peerUIDFn = orig }()
	if _, err := cl.FetchCAInfo(context.Background()); !errors.Is(err, ErrPeerUntrusted) {
		t.Fatalf("foreign-uid broker: want ErrPeerUntrusted, got %v", err)
	}
}

func TestHelloListIsPaddedAndBoundToTheConnection(t *testing.T) {
	e := startR3(t, nil, nil)
	get := func() HelloResponse {
		hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := hc.Get(e.url + PathHello + "?n=00112233445566778899aabbccddeeff")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var hr HelloResponse
		if err := json.NewDecoder(resp.Body).Decode(&hr); err != nil {
			t.Fatal(err)
		}
		return hr
	}
	a, b := get(), get()
	if len(a.Proofs) < 8 {
		t.Fatalf("2 grants must not be visible: %d proofs", len(a.Proofs))
	}
	// the proofs of two different connections (different client ports) differ
	if a.Proofs[0] == b.Proofs[0] && a.Proofs[1] == b.Proofs[1] {
		t.Fatal("proofs are not bound to the connection")
	}
}

// The socket location is re-checked on every new connection, not only when the client is built: a directory that
// becomes group-writable after the first request stops the next dial.
func TestUnixLocationIsRecheckedOnEveryNewConnection(t *testing.T) {
	dir, err := os.MkdirTemp("", "v4l")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	startR3Unix(t, sock)
	cl, err := NewUnixClient(sock, tokCarol)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.FetchCAInfo(context.Background()); err != nil {
		t.Fatalf("first request: %v", err)
	}
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	cl.httpClient.CloseIdleConnections()
	if _, err := cl.FetchCAInfo(context.Background()); !errors.Is(err, ErrSocketLocation) {
		t.Fatalf("directory made group-writable after the first request: want ErrSocketLocation, got %v", err)
	}
}

// A negative ttl_seconds is refused by issue-token and mint-cert (403), like every other value outside the ceiling.
func TestNegativeTTLSecondsIsRefused(t *testing.T) {
	e := startR3(t, nil, nil)
	for _, c := range []struct {
		name string
		path string
		body any
	}{
		{"issue-token", PathIssueToken, IssueTokenRequest{Principal: "operator", NodeID: "node-carol", TargetNodeID: "node-target", Scopes: []string{capability.ScopeExecReadonly}, TTLSeconds: -5}},
		{"mint-cert", PathMintCert, MintCertRequest{NodeID: "node-carol", Scopes: []string{capability.ScopeExecReadonly}, TTLSeconds: -5}},
	} {
		if st, body := rawPost(t, e.url, c.path, tokCarol, c.body); st != http.StatusForbidden {
			t.Errorf("%s with ttl_seconds=-5: want 403, got %d %s", c.name, st, body)
		}
	}
}

func privateSockDir(t *testing.T) (dir, sock string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "v4s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir, filepath.Join(dir, "s")
}

// A group-writable socket file in a private directory is refused too.
func TestGroupWritableSocketFileIsRefused(t *testing.T) {
	_, sock := privateSockDir(t)
	startR3Unix(t, sock)
	if err := os.Chmod(sock, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, err := NewUnixClient(sock, tokCarol); !errors.Is(err, ErrSocketLocation) {
		t.Fatalf("group-writable socket: want ErrSocketLocation, got %v", err)
	}
}

// The owner rule: when the caller's identity is swapped, the real owner looks foreign, so the socket and its
// directory are refused. (One uid in the sandbox: this is a seam, not a second user.)
func TestForeignOwnedSocketLocationIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root owns everything it may use")
	}
	_, sock := privateSockDir(t)
	startR3Unix(t, sock)
	orig := euidFn
	euidFn = func() int { return os.Geteuid() + 4242 }
	defer func() { euidFn = orig }()
	if _, err := NewUnixClient(sock, tokCarol); !errors.Is(err, ErrSocketLocation) {
		t.Fatalf("foreign-owned socket: want ErrSocketLocation, got %v", err)
	}
}

// If the kernel cannot say who the peer is, the connection is refused (fail closed), even when the number it
// returns alongside the error would be acceptable.
func TestPeerUIDErrorFailsClosed(t *testing.T) {
	_, sock := privateSockDir(t)
	startR3Unix(t, sock)
	cl, err := NewUnixClient(sock, tokCarol)
	if err != nil {
		t.Fatal(err)
	}
	orig := peerUIDFn
	peerUIDFn = func(net.Conn) (int, error) { return os.Geteuid(), errors.New("no peer credentials") }
	defer func() { peerUIDFn = orig }()
	if _, err := cl.FetchCAInfo(context.Background()); !errors.Is(err, ErrPeerUntrusted) {
		t.Fatalf("unknown peer: want ErrPeerUntrusted, got %v", err)
	}
}
