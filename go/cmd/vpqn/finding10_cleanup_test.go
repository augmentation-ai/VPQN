package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/augmentation-ai/vpqn/vpqn"
)

// mustGone fails unless every name is absent from dir.
func mustGone(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Fatalf("%s must be gone after cleanup (err=%v)", n, err)
		}
	}
}

// TestReviewUnlinkReceiptLostThenWipeFailureCompletes is Finding 10 (final):
// the remote revoke succeeds -> the receipt write fails -> link.json is
// removed -> the local wipe fails. A later unlink has no link record; it must
// still reach the local wipe and finish it, never stop at "not linked", and
// never send the revoked credential again. Repeating it stays a success.
func TestReviewUnlinkReceiptLostThenWipeFailureCompletes(t *testing.T) {
	srv, calls := revokeServer(t)
	dir := stateDir(t, srv.URL)
	for name, v := range map[string]string{"joined": "1\n", "control.url": srv.URL + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "link.json.tmp"), 0o700); err != nil { // the receipt write fails
		t.Fatal(err)
	}
	orig := forgetState
	t.Cleanup(func() { forgetState = orig })
	wipes := 0
	forgetState = func(d string) error {
		wipes++
		if wipes == 1 {
			return errors.New("simulated local wipe failure")
		}
		return vpqn.ForgetState(d)
	}

	if err := runUnlink(dir, io.Discard); err == nil {
		t.Fatal("first unlink must report the failed local wipe")
	}
	if calls.Load() != 1 {
		t.Fatalf("want exactly 1 remote revocation, got %d", calls.Load())
	}
	mustGone(t, dir, "link.json") // the revoked credential is off disk
	if _, err := os.Stat(filepath.Join(dir, "tsnet", "tailscaled.state")); err != nil {
		t.Fatalf("precondition: node state must still be present after the failed wipe: %v", err)
	}

	for i := 0; i < 3; i++ { // the retry, then repeats: idempotent
		var out bytes.Buffer
		if err := runUnlink(dir, &out); err != nil {
			t.Fatalf("retry %d after a revoke with a lost receipt did not reach cleanup: %v", i+1, err)
		}
		if !strings.Contains(out.String(), "local network state wiped") {
			t.Fatalf("retry %d did not report the wipe: %q", i+1, out.String())
		}
		mustGone(t, dir, "tsnet", "joined", "control.url", "link.json", "link.json.tmp")
	}
	if wipes < 2 {
		t.Fatalf("the local wipe was never retried (attempts=%d)", wipes)
	}
	if calls.Load() != 1 {
		t.Fatalf("revoked credential was sent again: %d remote calls, want 1", calls.Load())
	}
}

// TestReviewUnlinkAfterLinkRecordDeletedCompletes is the documented recovery
// ("delete link.json and run unlink again"): with no link record, a dead
// node's stale api.addr and its state on disk, unlink wipes everything and
// makes no remote call.
func TestReviewUnlinkAfterLinkRecordDeletedCompletes(t *testing.T) {
	srv, calls := revokeServer(t)
	dir := stateDir(t, srv.URL)
	if err := os.Remove(filepath.Join(dir, "link.json")); err != nil { // the user follows the advice
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stale := ln.Addr().String()
	ln.Close()
	for name, v := range map[string]string{"api.addr": stale + "\n", "api.token": "tok-api", "link.json.tmp": `{"token":"tok-1"}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := runUnlink(dir, io.Discard); err != nil {
		t.Fatalf("documented retry after removing link.json did not reach cleanup: %v", err)
	}
	mustGone(t, dir, "api.addr", "tsnet", "link.json", "link.json.tmp")
	if calls.Load() != 0 {
		t.Fatalf("no link record means no credential to send; got %d remote calls", calls.Load())
	}
}

// TestReviewUnlinkCorruptLinkRecordIsAnError: an unreadable record is never
// treated as "not linked": nothing is sent, nothing is wiped, and the error
// names the file to delete (which then leads to the path above).
func TestReviewUnlinkCorruptLinkRecordIsAnError(t *testing.T) {
	srv, calls := revokeServer(t)
	dir := stateDir(t, srv.URL)
	lp := filepath.Join(dir, "link.json")
	if err := os.WriteFile(lp, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runUnlink(dir, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "delete "+lp) {
		t.Fatalf("want an error naming %s to delete, got %v", lp, err)
	}
	if calls.Load() != 0 {
		t.Fatalf("an unreadable record must not send anything; got %d remote calls", calls.Load())
	}
	if _, err := os.Stat(filepath.Join(dir, "tsnet", "tailscaled.state")); err != nil {
		t.Fatalf("state wiped behind an unreadable record: %v", err)
	}
	if err := os.Remove(lp); err != nil {
		t.Fatal(err)
	}
	if err := runUnlink(dir, io.Discard); err != nil {
		t.Fatalf("after deleting the record as told, unlink must finish: %v", err)
	}
	mustGone(t, dir, "tsnet")
}
