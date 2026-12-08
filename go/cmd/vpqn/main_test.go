package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/augmentation-ai/vpqn/vpqn"
)

// TestUnlinkFailedCleanupIsRetryable verifies Finding 10b:
// if local cleanup fails after remote revocation, link.json stays on disk with
// revoked=true so retrying unlink finishes local cleanup without failing as
// "not linked" or failing on a second remote /unlink call.
func TestUnlinkFailedCleanupIsRetryable(t *testing.T) {
	var unlinkCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/unlink" {
			http.NotFound(w, r)
			return
		}
		if unlinkCalls.Add(1) > 1 {
			http.Error(w, "token already revoked", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tsnet"), 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "tsnet", "tailscaled.state")
	if err := os.WriteFile(statePath, []byte(`{"_machinekey":"eA=="}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeLink(dir, link{Base: srv.URL, DeviceID: "dev-1", Token: "tok-1"}); err != nil {
		t.Fatal(err)
	}

	orig := forgetState
	t.Cleanup(func() { forgetState = orig })
	forgetState = func(string) error { return errors.New("simulated wipe failure") }

	var out bytes.Buffer
	if err := runUnlink(dir, &out); err == nil {
		t.Fatal("first unlink must fail when local cleanup fails")
	}
	if unlinkCalls.Load() != 1 {
		t.Fatalf("want 1 remote /unlink call, got %d", unlinkCalls.Load())
	}
	l, err := readLink(dir)
	if err != nil {
		t.Fatalf("link.json must stay on disk for retry after failed cleanup: %v", err)
	}
	if !l.Revoked {
		t.Fatal("link.json must record revoked=true after remote revocation")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state should still be present before retry: %v", err)
	}

	// Retry once local cleanup can succeed: must not re-call remote /unlink.
	forgetState = vpqn.ForgetState
	out.Reset()
	if err := runUnlink(dir, &out); err != nil {
		t.Fatalf("retry unlink failed: %v", err)
	}
	if unlinkCalls.Load() != 1 {
		t.Fatalf("retry must not call remote /unlink again; got %d calls", unlinkCalls.Load())
	}
	if !strings.Contains(out.String(), "unlinked") {
		t.Fatalf("unexpected output: %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "link.json")); !os.IsNotExist(err) {
		t.Fatalf("link.json must be removed after successful cleanup, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tsnet")); !os.IsNotExist(err) {
		t.Fatalf("tsnet state must be wiped after retry, err=%v", err)
	}
	// A subsequent unlink is idempotent: it reports "not linked", makes no
	// remote call, and succeeds (Finding 10: the no-record path still cleans up).
	out.Reset()
	if err := runUnlink(dir, &out); err != nil || !strings.Contains(out.String(), "not linked") {
		t.Fatalf("want an idempotent not-linked success on an already-unlinked dir, got err=%v out=%q", err, out.String())
	}
	if unlinkCalls.Load() != 1 {
		t.Fatalf("an already-unlinked dir must not call remote /unlink; got %d calls", unlinkCalls.Load())
	}
}

// TestUnlinkRejectsRelativeDir ensures a bad destructive path fails before remote revocation.
func TestUnlinkRejectsRelativeDir(t *testing.T) {
	var out bytes.Buffer
	if err := runUnlink("relative/path", &out); err == nil {
		t.Fatal("runUnlink must reject a relative directory")
	}
}

// TestCallFailsOnTruncatedHTTPBody verifies Finding 10c:
// doCall returns an error when an HTTP 200 response body is truncated mid-transfer.
func TestCallFailsOnTruncatedHTTPBody(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1024)
		_, _ = c.Read(buf)
		// Declare 64 bytes of body, send only 10 bytes, then close abruptly.
		_, _ = fmt.Fprint(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{\"left\": t")
	}()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "api.addr"), []byte(ln.Addr().String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "api.token"), []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := doCall(dir, "POST", "/v1/leave", "", &out); err == nil {
		t.Fatal("doCall must fail on a truncated HTTP response body")
	}
}

func TestValidateLinkBaseAndPairRequiresHTTPS(t *testing.T) {
	// Remote HTTP is always refused (with or without the loopback test flag).
	for _, allow := range []bool{false, true} {
		if _, err := validateLinkBase("http://link.example.com", allow); err == nil {
			t.Fatalf("remote http:// must be rejected (allowLoopback=%v)", allow)
		}
		if _, err := validateLinkBase("http://198.51.100.10:8080", allow); err == nil {
			t.Fatalf("non-loopback IP http:// must be rejected (allowLoopback=%v)", allow)
		}
	}
	// Loopback HTTP is refused by default, permitted only with explicit loopback flag.
	if _, err := validateLinkBase("http://127.0.0.1:18095", false); err == nil {
		t.Fatal("loopback http:// must be rejected without --allow-insecure-loopback")
	}
	if got, err := validateLinkBase("http://127.0.0.1:18095/", true); err != nil || got != "http://127.0.0.1:18095" {
		t.Fatalf("loopback http:// with flag: got=%q err=%v", got, err)
	}
	if got, err := validateLinkBase("http://[::1]:18095", true); err != nil || got != "http://[::1]:18095" {
		t.Fatalf("ipv6 loopback http:// with flag: got=%q err=%v", got, err)
	}
	// HTTPS is always accepted.
	if got, err := validateLinkBase("https://link.example.com/", false); err != nil || got != "https://link.example.com" {
		t.Fatalf("https:// link-base: got=%q err=%v", got, err)
	}
	// End-to-end pair() refuses remote HTTP before making any network call.
	if err := pair(t.TempDir(), "http://link.example.com", "AAAA-2222", "dev", false); err == nil {
		t.Fatal("pair must refuse non-HTTPS remote link-base")
	}
	// End-to-end pair() refuses loopback HTTP without flag and succeeds with flag.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"device_id":"d1","token":"t1"}`))
	}))
	t.Cleanup(srv.Close)
	if err := pair(t.TempDir(), srv.URL, "AAAA-2222", "dev", false); err == nil {
		t.Fatal("pair must refuse loopback http:// without allowInsecureLoopback")
	}
	dir := t.TempDir()
	if err := pair(dir, srv.URL, "AAAA-2222", "dev", true); err != nil {
		t.Fatalf("pair with explicit loopback flag failed: %v", err)
	}
}

func TestRunStatusPill(t *testing.T) {
	// Missing api.addr -> Disconnected cleanly.
	var out bytes.Buffer
	if err := runStatus(t.TempDir(), &out); err != nil {
		t.Fatalf("missing node status failed: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "VPQN · Disconnected" {
		t.Fatalf("want VPQN · Disconnected, got %q", got)
	}

	// Live API returning direct PQ status_pill.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/health" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-status" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"healthy":true,"state":"Running","connection_mode":"direct","status_pill":"VPQN · Direct P2P (Post-Quantum)"}`))
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	addr := strings.TrimPrefix(srv.URL, "http://")
	if err := os.WriteFile(filepath.Join(dir, "api.addr"), []byte(addr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "api.token"), []byte("tok-status\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runStatus(dir, &out); err != nil {
		t.Fatalf("live status failed: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != "VPQN · Direct P2P (Post-Quantum)" {
		t.Fatalf("want live pill, got %q", got)
	}
}

// TestCLIHelpFlagsExitZero verifies v0.1.1 CLI regression (closing v0.1.0 exit-2
// on --help): running the built vpqn binary with --help, -h, or help exits 0 with
// usage text on stdout and empty stderr, while missing/unknown commands exit 2.
func TestCLIHelpFlagsExitZero(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "vpqn")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build vpqn failed: %v\n%s", err, out)
	}

	for _, arg := range []string{"--help", "-h", "help"} {
		t.Run("help_"+arg, func(t *testing.T) {
			cmd := exec.Command(bin, arg)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("vpqn %s exited non-zero: %v (stdout=%q stderr=%q)", arg, err, stdout.String(), stderr.String())
			}
			if !strings.Contains(stdout.String(), "usage: vpqn ") {
				t.Fatalf("vpqn %s missing usage on stdout: %q", arg, stdout.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("vpqn %s wrote unexpected stderr: %q", arg, stderr.String())
			}
		})
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "no_args", args: nil},
		{name: "unknown_cmd", args: []string{"no-such-subcommand"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bin, tc.args...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
				t.Fatalf("vpqn %v want exit code 2, got err=%v", tc.args, err)
			}
			if !strings.Contains(stderr.String(), "usage: vpqn ") {
				t.Fatalf("vpqn %v missing usage on stderr: %q", tc.args, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("vpqn %v wrote unexpected stdout: %q", tc.args, stdout.String())
			}
		})
	}
}
