// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

// r4 behavioural tests that use only API present in r3, so they run RED against the r3 baseline.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

// recorder accepts connections on ln, records every byte clients send, and answers like a hostile peer (valid HTTP,
// bogus proofs) so the client would proceed if it trusted the answer.
type recorder struct {
	mu   sync.Mutex
	seen bytes.Buffer
}

func (r *recorder) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			buf := make([]byte, 8192)
			for {
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				n, err := c.Read(buf)
				r.mu.Lock()
				r.seen.Write(buf[:n])
				r.mu.Unlock()
				if n > 0 {
					body := `{"proofs":["` + strings.Repeat("00", 32) + `"]}`
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + itoa(len(body)) + "\r\n\r\n" + body))
				}
				if err != nil {
					return
				}
			}
		}(c)
	}
}

func (r *recorder) got() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen.String()
}

func noBearer(t *testing.T, label, got string) {
	t.Helper()
	l := strings.ToLower(got)
	if strings.Contains(got, tokCarol) || strings.Contains(l, "authorization") || strings.Contains(l, "bearer") {
		t.Fatalf("%s: bearer bytes reached a broker that never proved itself: %q", label, got)
	}
}

// The client authenticated once; the broker then restarts and a squatter takes the same loopback port or socket path.
// The next request must send the squatter zero bearer bytes.
func TestBrokerSwappedAfterTheFirstRequestGetsZeroBearerBytes(t *testing.T) {
	t.Run("loopback", func(t *testing.T) {
		e := startR3(t, nil, nil)
		cl, err := NewLoopbackClient(e.url, tokCarol)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cl.FetchCAInfo(context.Background()); err != nil {
			t.Fatalf("first request: %v", err)
		}
		addr := e.srv.Addr()
		_ = e.srv.Close() // the real broker goes away; its keep-alive connections end with it
		var ln net.Listener
		for i := 0; i < 50; i++ {
			if ln, err = net.Listen("tcp", addr); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if ln == nil {
			t.Skipf("could not take over %s: %v", addr, err)
		}
		defer ln.Close()
		rec := &recorder{}
		go rec.serve(ln)
		if _, err := cl.FetchCAInfo(context.Background()); err == nil {
			t.Fatal("request to a squatter succeeded")
		}
		time.Sleep(150 * time.Millisecond)
		noBearer(t, "loopback squatter", rec.got())
	})
	t.Run("unix", func(t *testing.T) {
		dir, err := os.MkdirTemp("", "v4")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		sock := filepath.Join(dir, "s")
		e := startR3Unix(t, sock)
		cl, err := NewUnixClient(sock, tokCarol)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cl.FetchCAInfo(context.Background()); err != nil {
			t.Fatalf("first request: %v", err)
		}
		_ = e.Close() // removes the socket
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sock, 0o600); err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		rec := &recorder{}
		go rec.serve(ln)
		if _, err := cl.FetchCAInfo(context.Background()); err == nil {
			t.Fatal("request to a squatter succeeded")
		}
		time.Sleep(150 * time.Millisecond)
		noBearer(t, "unix squatter", rec.got())
	})
}

// A squatter that forwards everything to the real broker (including the hello, whose proof is genuine) must still get
// zero bearer bytes: the proof is bound to the connection it was made on.
func TestRelaySquatterGetsZeroBearerBytes(t *testing.T) {
	e := startR3(t, nil, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var seen bytes.Buffer
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				up, err := net.Dial("tcp", e.srv.Addr())
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, io.TeeReader(c, &lockedWriter{&mu, &seen})) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	cl, err := NewLoopbackClient("http://"+ln.Addr().String(), tokCarol)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.FetchCAInfo(context.Background()); err == nil {
		t.Fatal("a relayed broker was accepted")
	}
	time.Sleep(150 * time.Millisecond)
	mu.Lock()
	got := seen.String()
	mu.Unlock()
	noBearer(t, "relay", got)
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func TestSocketInAGroupWritableDirectoryIsRefused(t *testing.T) {
	dir, err := os.MkdirTemp("", "v4g")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	startR3Unix(t, sock)
	if _, err := NewUnixClient(sock, tokCarol); err != nil {
		t.Fatalf("0700 dir must work: %v", err)
	}
	for _, m := range []os.FileMode{0o770, 0o777, 0o720, 0o702} {
		if err := os.Chmod(dir, m); err != nil {
			t.Fatal(err)
		}
		if _, err := NewUnixClient(sock, tokCarol); err == nil {
			t.Fatalf("socket in a directory with mode %o accepted", m)
		}
	}
}

// A TTL so large that seconds*1e9 wraps to a small positive duration must be refused as an integer, before any
// duration is built and before the phone is prompted.
func TestHugeTTLSecondsIsRefusedBeforeDurationConversion(t *testing.T) {
	e := startR3(t, nil, nil)
	const wrap = 18446744074 // 18446744074 * 1e9 wraps to ~0.29 s in int64 nanoseconds
	before := e.prompts.get()
	for _, c := range []struct {
		name string
		path string
		body any
	}{
		{"biometric-approve", PathBiometricApprove, BiometricApproveRequest{Scope: capability.ScopeADBInstall, CallerNodeID: "node-carol", TargetNodeID: "node-target", TargetSHA256: okSHA, TTLSeconds: wrap}},
		{"issue-token", PathIssueToken, IssueTokenRequest{Principal: "operator", NodeID: "node-carol", TargetNodeID: "node-target", Scopes: []string{capability.ScopeExecReadonly}, TTLSeconds: wrap}},
		{"mint-cert", PathMintCert, MintCertRequest{NodeID: "node-carol", Scopes: []string{capability.ScopeExecReadonly}, TTLSeconds: wrap}},
	} {
		st, body := rawPost(t, e.url, c.path, tokCarol, c.body)
		if st != http.StatusForbidden {
			t.Errorf("%s with ttl_seconds=%d: want 403 from the grant ceiling, got %d %s", c.name, wrap, st, body)
		}
	}
	if got := e.prompts.get(); got != before {
		t.Fatalf("a huge TTL reached the phone prompt %d time(s)", got-before)
	}
}

// startR3Unix serves the same two grants as startR3 on a unix socket.
func startR3Unix(t *testing.T, sock string) *Server {
	t.Helper()
	ca, err := cert.NewCA("r4-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, ipriv, _ := ed25519.GenerateKey(rand.Reader)
	_, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	srv, err := StartUnix(sock, ServerConfig{
		Grants: []Grant{{Name: "carol", Token: tokCarol, CallerNodeID: "node-carol", TargetNodeIDs: []string{"node-target"},
			Scopes: []string{capability.ScopeADBInstall, capability.ScopeExecReadonly}, MaxTTL: 20 * time.Second}},
		CA: ca, IssuerPriv: ipriv, BioKeyID: "hw-r4", BioPriv: bpriv,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}
