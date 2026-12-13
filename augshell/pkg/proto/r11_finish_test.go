// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

// DialADB's context deadline applies only to the dial/authorize handshake and must NOT kill an active bridge after DialADB returns.
func TestR11DialADBCtxTimeoutDoesNotKillIdleBridge(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ca, err := cert.NewCA("adb-r11-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "device-r11", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBLogcat})
	if err != nil {
		t.Fatal(err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-r11-cli", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBLogcat})
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gotCh := make(chan string, 1)
	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID:          "device-r11",
		CA:              ca,
		Rotator:         srvRot,
		IssuerPub:       issuerPub,
		NowFn:           func() time.Time { return now },
		ADBOpaqueStream: true,
		ADBDialLocal: func(ctx context.Context) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				buf := make([]byte, 16)
				if n, err := b.Read(buf); err == nil {
					gotCh <- string(buf[:n])
				}
				_, _ = io.Copy(io.Discard, b)
			}()
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	tok, err := capability.Mint(issuerPriv, "op", "node-r11-cli", "device-r11", []string{capability.ScopeADBLogcat}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	cli := &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "device-r11"}

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer dialCancel()
	conn, err := cli.DialADB(dialCtx, srv.Addr(), tok, nil, capability.ScopeADBLogcat, "logcat", "")
	if err != nil {
		t.Fatalf("DialADB: %v", err)
	}
	defer conn.Close()

	// Wait well past dialCtx's 250ms timeout; the returned bridge conn must stay alive.
	time.Sleep(400 * time.Millisecond)
	if _, err := conn.Write([]byte("still-alive")); err != nil {
		t.Fatalf("write after dialCtx expiry failed: %v", err)
	}
	select {
	case got := <-gotCh:
		if got != "still-alive" {
			t.Fatalf("got %q want still-alive", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bridged bytes after dialCtx expired")
	}
}

// Background reaper must prune expired sessions without requiring a new TransferPlan RPC.
func TestR11TransferSessionBackgroundReaperAndCloseClear(t *testing.T) {
	srv, cli, issuerPriv, _, _, _, now := startR7CustomServer(t, func(c *ServerConfig) {
		c.TransferSessionTTL = 80 * time.Millisecond
		c.NowFn = time.Now
	})
	tok, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeFSPut}, time.Now(), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_ = now
	src := filepath.Join(t.TempDir(), "r.bin")
	if err := os.WriteFile(src, bytes.Repeat([]byte("R"), 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transfer.BuildManifest(src, 1024)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := cli.rpc(context.Background(), srv.Addr(), Request{
		Method: MethodTransferPlan, Scope: capability.ScopeFSPut, Token: tok, Manifest: &m,
	})
	if err != nil || !plan.OK {
		t.Fatalf("plan: %+v err=%v", plan, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.sessMu.Lock()
		n := len(srv.sessions)
		srv.sessMu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("expired transfer session was not reaped by background reaper")
}

// MethodTransferAbort must enforce token ownership and reject foreign tokens.
func TestR11TransferAbortMethodSecurity(t *testing.T) {
	srv, cli, issuerPriv, _, _, _, now := startR7CustomServer(t, nil)
	tokA, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeFSPut}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tokB, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeFSPut}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "a.bin")
	if err := os.WriteFile(src, bytes.Repeat([]byte("A"), 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transfer.BuildManifest(src, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	plan, err := cli.rpc(ctx, srv.Addr(), Request{Method: MethodTransferPlan, Scope: capability.ScopeFSPut, Token: tokA, Manifest: &m})
	if err != nil || !plan.OK {
		t.Fatalf("plan: %+v err=%v", plan, err)
	}
	// tokB must NOT be able to abort tokA's session.
	deny, err := cli.rpc(ctx, srv.Addr(), Request{
		Method: MethodTransferAbort, Scope: capability.ScopeFSPut, Token: tokB, TransferSessionID: plan.TransferSessionID,
	})
	if err != nil || deny.OK {
		t.Fatalf("foreign token must not abort another token's session: %+v err=%v", deny, err)
	}
	// tokA aborts its own session cleanly.
	allow, err := cli.rpc(ctx, srv.Addr(), Request{
		Method: MethodTransferAbort, Scope: capability.ScopeFSPut, Token: tokA, TransferSessionID: plan.TransferSessionID,
	})
	if err != nil || !allow.OK {
		t.Fatalf("owner token failed to abort its session: %+v err=%v", allow, err)
	}
	srv.sessMu.Lock()
	rem := len(srv.sessions)
	srv.sessMu.Unlock()
	if rem != 0 {
		t.Fatalf("expected 0 sessions after abort, got %d", rem)
	}
}

// TransferPut with a ChunkBLAKE3 that differs from the manifest chunk BLAKE3 must be refused before decompressing.
func TestR11TransferPutMismatchedBLAKE3Refused(t *testing.T) {
	srv, cli, issuerPriv, hwPriv, store, _, now := startR7CustomServer(t, func(c *ServerConfig) {
		c.RequireDualBLAKE3 = true
	})
	tok, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeFSPut}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("M"), 1024)
	src := filepath.Join(t.TempDir(), "m.bin")
	if err := os.WriteFile(src, chunk, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transfer.BuildManifest(src, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	plan, err := cli.rpc(ctx, srv.Addr(), Request{Method: MethodTransferPlan, Scope: capability.ScopeFSPut, Token: tok, Manifest: &m})
	if err != nil || !plan.OK {
		t.Fatalf("plan: %+v err=%v", plan, err)
	}
	bio, err := biometric.Sign(hwPriv, "hw-key-r7c", capability.ScopeFSPut, "node-r7c-cli", "node-r7c-srv", m.FileSHA256, now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Send invalid flate bytes alongside mismatched ChunkBLAKE3: the manifest BLAKE3 check must reject it BEFORE DecompressChunk runs.
	put, err := cli.rpc(ctx, srv.Addr(), Request{
		Method: MethodTransferPut, Scope: capability.ScopeFSPut, Token: tok, Biometric: &bio,
		TransferSessionID: plan.TransferSessionID, ChunkSHA256: shaHexR7(chunk),
		ChunkBLAKE3: strings.Repeat("f", 64), ChunkCompressed: []byte("not-valid-flate-stream"),
	})
	if err != nil || put.OK || !strings.Contains(put.Error, transfer.ErrBadBlake3Hash.Error()) {
		t.Fatalf("expected ErrBadBlake3Hash on mismatched ChunkBLAKE3 before decompression, got %+v err=%v", put, err)
	}
	if store.Has(shaHexR7(chunk)) {
		t.Fatal("chunk stored despite mismatched BLAKE3")
	}
}

// AssembleInRoot must enforce os.Root confinement, disallow .chunks, and refuse symlinked root/parents/targets.
func TestR11AssembleInRootHardening(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in.bin")
	payload := []byte("assemble-in-root-payload")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := transfer.OpenChunkStore(filepath.Join(dir, "chunks"))
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := transfer.TransferParallel(src, store, 1, 1024, 0)
	if err != nil {
		t.Fatal(err)
	}
	rootDir := filepath.Join(dir, "root")
	if err := store.AssembleStrictInRoot(m, rootDir, "nested/ok.bin"); err != nil {
		t.Fatalf("AssembleStrictInRoot valid: %v", err)
	}
	if err := store.AssembleStrictInRoot(m, rootDir, ".chunks/bad"); !errors.Is(err, transfer.ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape for .chunks, got %v", err)
	}
	symRoot := filepath.Join(dir, "symroot")
	if err := os.Symlink(rootDir, symRoot); err != nil {
		t.Fatal(err)
	}
	if err := store.AssembleStrictInRoot(m, symRoot, "a.bin"); !errors.Is(err, transfer.ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused for symlinked rootDir, got %v", err)
	}
	if err := os.Symlink(dir, filepath.Join(rootDir, "parentsym")); err != nil {
		t.Fatal(err)
	}
	if err := store.AssembleStrictInRoot(m, rootDir, "parentsym/pwn.bin"); !errors.Is(err, transfer.ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused for symlinked parent dir, got %v", err)
	}
}

// TestR11SecurityMDMatchesVPQNPolicy verifies augshell/SECURITY.md defers to ../SECURITY.md
// and contains zero unapproved plaintext e-mail addresses.
func TestR11SecurityMDMatchesVPQNPolicy(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "SECURITY.md"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "../SECURITY.md") || strings.Contains(s, "@") {
		t.Fatalf("SECURITY.md must point to ../SECURITY.md and contain no raw e-mail addresses")
	}
}
