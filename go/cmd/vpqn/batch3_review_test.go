package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// revokeServer counts /unlink calls; the first revokes, every later call is a
// 401 because the credential no longer exists, exactly like the real service.
func revokeServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 1 {
			http.Error(w, "token already revoked", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func stateDir(t *testing.T, base string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tsnet"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tsnet", "tailscaled.state"), []byte(`{"_machinekey":"eA=="}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeLink(dir, link{Base: base, DeviceID: "dev-1", Token: "tok-1"}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestReviewUnlinkStaleAPIAddr is Finding 10, residual 2: an api.addr left by
// a node that died abruptly names a dead endpoint. unlink must prove it stale
// (nothing listens) and finish the local wipe, not fail every retry.
func TestReviewUnlinkStaleAPIAddr(t *testing.T) {
	srv, calls := revokeServer(t)
	dir := stateDir(t, srv.URL)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stale := ln.Addr().String()
	ln.Close()
	for name, v := range map[string]string{"api.addr": stale + "\n", "api.token": "tok-api"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := runUnlink(dir, &out); err != nil {
		t.Fatalf("unlink blocked by a stale api.addr (remote revocations=%d): %v", calls.Load(), err)
	}
	if calls.Load() != 1 {
		t.Fatalf("want exactly 1 remote revocation, got %d", calls.Load())
	}
	for _, gone := range []string{"api.addr", "link.json", "tsnet"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); !os.IsNotExist(err) {
			t.Fatalf("%s must be gone after unlink (err=%v)", gone, err)
		}
	}
}

// TestReviewUnlinkLiveAPIAddrIsNotStale: an address that still accepts
// connections is a live owner, never "stale"; a failing leave call stays an
// error and nothing is wiped behind its back.
func TestReviewUnlinkLiveAPIAddrIsNotStale(t *testing.T) {
	srv, _ := revokeServer(t)
	dir := stateDir(t, srv.URL)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "busy", http.StatusInternalServerError)
	}))
	t.Cleanup(api.Close)
	for name, v := range map[string]string{"api.addr": strings.TrimPrefix(api.URL, "http://") + "\n", "api.token": "tok-api"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := runUnlink(dir, io.Discard); err == nil {
		t.Fatal("a live owner that fails to leave must be an error")
	}
	if _, err := os.Stat(filepath.Join(dir, "tsnet", "tailscaled.state")); err != nil {
		t.Fatalf("state wiped while its owner was still live: %v", err)
	}
}

// TestReviewUnlinkReceiptWriteFailureNeverReusesRevokedCredential is Finding
// 10, residual 3: the remote revoke succeeds, then the local "revoked" receipt
// cannot be written. No later attempt may send the revoked credential again.
func TestReviewUnlinkReceiptWriteFailureNeverReusesRevokedCredential(t *testing.T) {
	srv, calls := revokeServer(t)
	dir := stateDir(t, srv.URL)
	tmp := filepath.Join(dir, "link.json.tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil { // makes the receipt write fail
		t.Fatal(err)
	}
	_ = runUnlink(dir, io.Discard) // may finish or fail; it must not leave the credential behind
	if l, err := readLink(dir); err == nil && !l.Revoked {
		t.Fatalf("revoked credential left on disk as live (token %q, revoked=%v)", l.Token, l.Revoked)
	}
	// The finished local cleanup also removes the half-written receipt.
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		_ = runUnlink(dir, io.Discard)
	}
	if calls.Load() != 1 {
		t.Fatalf("revoked credential was sent again: %d remote calls, want 1", calls.Load())
	}
}

// TestReviewUnlink401IsNeverSuccess: a 401 from the revoke call is not proof
// that this device was revoked. It is an error, local state stays, and the
// link record is not rewritten as revoked.
func TestReviewUnlink401IsNeverSuccess(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	dir := stateDir(t, srv.URL)
	var out bytes.Buffer
	if err := runUnlink(dir, &out); err == nil {
		t.Fatal("a 401 must never be treated as a completed unlink")
	}
	if strings.Contains(out.String(), "unlinked") {
		t.Fatalf("claimed success on a 401: %q", out.String())
	}
	l, err := readLink(dir)
	if err != nil || l.Revoked {
		t.Fatalf("link record must be untouched after a 401 (err=%v revoked=%v)", err, l.Revoked)
	}
	if _, err := os.Stat(filepath.Join(dir, "tsnet", "tailscaled.state")); err != nil {
		t.Fatalf("state wiped on a 401: %v", err)
	}
}
