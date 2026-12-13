// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

// r3 behavioural tests that use only API present in r2, so they can run RED against the r2 baseline.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

const (
	tokCarol = "carol-bearer-token-0123456789a"
	okSHA    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

type r3Env struct {
	url     string
	now     func() time.Time
	setNow  func(time.Time)
	srv     *Server
	prompts *int32Counter
}

type int32Counter struct {
	mu sync.Mutex
	n  int
}

func (c *int32Counter) inc() { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *int32Counter) get() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func startR3(t *testing.T, mod func(*ServerConfig), approver ApproverFunc) *r3Env {
	t.Helper()
	var nowMu sync.Mutex
	cur := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return cur }
	ca, err := cert.NewCA("r3-ca", nowFn)
	if err != nil {
		t.Fatal(err)
	}
	_, ipriv, _ := ed25519.GenerateKey(rand.Reader)
	_, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	cnt := &int32Counter{}
	if approver == nil {
		approver = func(context.Context, BiometricApproveRequest) (bool, error) { return true, nil }
	}
	cfg := ServerConfig{
		Grants: []Grant{
			{Name: "carol", Token: tokCarol, CallerNodeID: "node-carol", TargetNodeIDs: []string{"node-target"},
				Scopes: []string{capability.ScopeADBInstall, capability.ScopeExecReadonly}, MaxTTL: 20 * time.Second},
			{Name: "dave", Token: "dave-bearer-token-0123456789ab", CallerNodeID: "node-dave", TargetNodeIDs: []string{"node-target"},
				Scopes: []string{capability.ScopeADBInstall}},
		},
		CA: ca, IssuerPriv: ipriv, BioKeyID: "hw-r3", BioPriv: bpriv, NowFn: nowFn,
		Approver: func(ctx context.Context, r BiometricApproveRequest) (bool, error) { cnt.inc(); return approver(ctx, r) },
	}
	if mod != nil {
		mod(&cfg)
	}
	srv, err := StartLoopback("127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return &r3Env{url: "http://" + srv.Addr(), now: nowFn, setNow: func(v time.Time) { nowMu.Lock(); cur = v; nowMu.Unlock() }, srv: srv, prompts: cnt}
}

// rawPost sends a request with the bearer straight to the server (no client handshake) and returns the status+body.
func rawPost(t *testing.T, url, path, tok string, body any) (int, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, url+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

func approveReq(ttl int, sha string) BiometricApproveRequest {
	return BiometricApproveRequest{Scope: capability.ScopeADBInstall, CallerNodeID: "node-carol", TargetNodeID: "node-target", TargetSHA256: sha, TTLSeconds: ttl}
}

// An unauthenticated vault peer must receive zero bearer bytes (and nothing derived from the bearer) before it has
// proved it knows the secret.
func TestNoBearerBytesReachAnUnauthenticatedBroker(t *testing.T) {
	check := func(t *testing.T, ln net.Listener, mk func() (*Client, error)) {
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
					buf := make([]byte, 8192)
					for {
						_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
						n, err := c.Read(buf)
						mu.Lock()
						seen.Write(buf[:n])
						mu.Unlock()
						if n > 0 {
							// a hostile broker that says yes to everything, with a made-up proof
							body := `{"proofs":["` + strings.Repeat("00", 32) + `"],"ca_pem":"x"}`
							_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + itoa(len(body)) + "\r\n\r\n" + body))
						}
						if err != nil {
							return
						}
					}
				}(c)
			}
		}()
		cl, err := mk()
		if err != nil {
			t.Fatal(err)
		}
		_, _, _ = cl.MintTLSCert(context.Background(), "node-client-01", 10*time.Minute, []string{capability.ScopeExecReadonly})
		_, _ = cl.FetchCAInfo(context.Background())
		time.Sleep(200 * time.Millisecond)
		mu.Lock()
		got := seen.String()
		mu.Unlock()
		if strings.Contains(got, tokCarol) || strings.Contains(strings.ToLower(got), "authorization") || strings.Contains(strings.ToLower(got), "bearer") {
			t.Fatalf("bearer bytes reached an unauthenticated broker: %q", got)
		}
	}
	t.Run("loopback", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		check(t, ln, func() (*Client, error) { return NewLoopbackClient("http://"+ln.Addr().String(), tokCarol) })
	})
	t.Run("unix", func(t *testing.T) {
		dir, err := os.MkdirTemp("", "v3")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		sock := filepath.Join(dir, "s")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sock, 0o600); err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		check(t, ln, func() (*Client, error) { return NewUnixClient(sock, tokCarol) })
	})
}

func itoa(n int) string { return strconv.Itoa(n) }

// Omitted TTL honors a shorter grant cap; an explicit excess is refused BEFORE the phone is prompted.
func TestApproveTTLIsClampedToTheGrantBeforePrompting(t *testing.T) {
	e := startR3(t, nil, nil)
	st, body := rawPost(t, e.url, PathBiometricApprove, tokCarol, approveReq(0, okSHA))
	if st != http.StatusOK {
		t.Fatalf("omitted ttl: %d %s", st, body)
	}
	var out BiometricApproveResponse
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if life := out.Assertion.ExpiresAtUnix - out.Assertion.IssuedAtUnix; life != 20 {
		t.Fatalf("omitted ttl must use the grant cap of 20 s, got %d s", life)
	}
	before := e.prompts.get()
	for name, req := range map[string]BiometricApproveRequest{
		"ttl above grant cap": approveReq(30, okSHA),
		"negative ttl":        approveReq(-5, okSHA),
		"ttl above 60 s":      approveReq(3600, okSHA),
		"bad sha":             approveReq(10, "zz"),
		"short sha":           approveReq(10, okSHA[:60]),
	} {
		if st, body := rawPost(t, e.url, PathBiometricApprove, tokCarol, req); st == http.StatusOK {
			t.Fatalf("%s must be refused, got 200 %s", name, body)
		}
	}
	if got := e.prompts.get(); got != before {
		t.Fatalf("invalid requests reached the phone prompt %d time(s)", got-before)
	}
	// a grant without its own cap still gets the 60 s biometric maximum when ttl is omitted
	_, body = rawPost(t, e.url, PathBiometricApprove, "dave-bearer-token-0123456789ab", BiometricApproveRequest{Scope: capability.ScopeADBInstall, CallerNodeID: "node-dave", TargetNodeID: "node-target", TargetSHA256: okSHA})
	_ = json.Unmarshal([]byte(body), &out)
	if life := out.Assertion.ExpiresAtUnix - out.Assertion.IssuedAtUnix; life != 60 {
		t.Fatalf("grant without a cap: want 60 s, got %d", life)
	}
}

// One prompt in flight per grant, and a small rate limit.
func TestApprovePromptsAreBoundedPerGrant(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	e := startR3(t, nil, func(ctx context.Context, r BiometricApproveRequest) (bool, error) {
		if r.CallerNodeID == "node-carol" && r.TTLSeconds == 11 {
			started <- struct{}{}
			<-release
		}
		return true, nil
	})
	first := make(chan int, 1)
	go func() { st, _ := rawPost(t, e.url, PathBiometricApprove, tokCarol, approveReq(11, okSHA)); first <- st }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first prompt never started")
	}
	if st, _ := rawPost(t, e.url, PathBiometricApprove, tokCarol, approveReq(10, okSHA)); st != http.StatusTooManyRequests {
		t.Fatalf("second concurrent prompt for the same grant must be refused 429, got %d", st)
	}
	// another grant is not blocked by carol's pending prompt
	if st, _ := rawPost(t, e.url, PathBiometricApprove, "dave-bearer-token-0123456789ab", BiometricApproveRequest{Scope: capability.ScopeADBInstall, CallerNodeID: "node-dave", TargetNodeID: "node-target", TargetSHA256: okSHA}); st != http.StatusOK {
		t.Fatalf("other grant blocked: %d", st)
	}
	close(release)
	if st := <-first; st != http.StatusOK {
		t.Fatalf("first prompt status %d", st)
	}
	// rate limit: a flood of sequential prompts must hit 429 well before 50
	limited := 0
	for i := 0; i < 50; i++ {
		if st, _ := rawPost(t, e.url, PathBiometricApprove, tokCarol, approveReq(10, okSHA)); st == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("51 prompts in a row were all accepted: no rate limit")
	}
	if e.prompts.get() > 20 {
		t.Fatalf("a flood caused %d phone prompts", e.prompts.get())
	}
}

func TestAuditReceiptsAreBounded(t *testing.T) {
	e := startR3(t, nil, nil)
	const total = 10050
	for i := 1; i <= total; i++ {
		ent := audit.Entry{Seq: uint64(i), Hash: strings.Repeat("a", 64), Decision: "allow"}
		if st, body := rawPost(t, e.url, PathAuditReceipt, tokCarol, ent); st != http.StatusOK {
			t.Fatalf("receipt %d: %d %s", i, st, body)
		}
	}
	if n := len(e.srv.Receipts()); n > 10000 {
		t.Fatalf("receipts grew to %d (unbounded)", n)
	}
}

// Trust pins another user can write are not pins.
func TestTrustFileWritableByOthersIsRefused(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o664, 0o666, 0o660, 0o622} {
		p := filepath.Join(dir, "pin-"+hex.EncodeToString([]byte{byte(mode)}))
		if err := os.WriteFile(p, []byte("pin\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadTrustFile(p); err == nil {
			t.Fatalf("trust file with mode %o accepted", mode)
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o644, 0o444, 0o400} {
		p := filepath.Join(dir, "ok-"+hex.EncodeToString([]byte{byte(mode)}))
		if err := os.WriteFile(p, []byte("pin\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadTrustFile(p); err != nil {
			t.Fatalf("trust file with mode %o refused: %v", mode, err)
		}
	}
}
