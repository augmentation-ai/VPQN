// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/blake3"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

func startR7CustomServer(t *testing.T, mod func(*ServerConfig)) (*Server, *Client, ed25519.PrivateKey, ed25519.PrivateKey, *transfer.ChunkStore, string, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	tmp := t.TempDir()
	ca, err := cert.NewCA("r7-custom-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "node-r7c-srv", 10*time.Minute, 2*time.Minute, []string{
		capability.ScopeExecReadonly, capability.ScopeFSPut, capability.ScopeDeployBundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-r7c-cli", 10*time.Minute, 2*time.Minute, []string{
		capability.ScopeExecReadonly, capability.ScopeFSPut, capability.ScopeDeployBundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(filepath.Join(tmp, "audit.jsonl"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	tRoot := filepath.Join(tmp, "incoming")
	store, err := transfer.OpenChunkStore(filepath.Join(tmp, "chunks"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := ServerConfig{
		NodeID:       "node-r7c-srv",
		CA:           ca,
		Rotator:      srvRot,
		IssuerPub:    issuerPub,
		BioVerifier:  biometric.NewVerifier(map[string]ed25519.PublicKey{"hw-key-r7c": hwPub}, func() time.Time { return now }),
		Audit:        aud,
		ChunkStore:   store,
		TransferRoot: tRoot,
		NowFn:        func() time.Time { return now },
	}
	if mod != nil {
		mod(&cfg)
	}
	srv, err := StartServer("127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "node-r7c-srv"}, issuerPriv, hwPriv, store, tRoot, now
}

func TestR7CustomDeadlinesAndSemaphoreRecovery(t *testing.T) {
	srv, cli, _, _, _, _, _ := startR7CustomServer(t, func(c *ServerConfig) {
		c.MaxConns = 2
		c.HandshakeTimeout = 150 * time.Millisecond
		c.FrameReadTimeout = 150 * time.Millisecond
	})

	// Hold both connection slots with silent TCP clients; 3rd client must wait/timeout while slots are full,
	// then succeed once the server's HandshakeTimeout reaps the silent connections.
	c1, err := net.DialTimeout("tcp", srv.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp", srv.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	shortCtx, cancel := context.WithTimeout(context.Background(), 70*time.Millisecond)
	defer cancel()
	if resp, err := cli.WhoAmI(shortCtx, srv.Addr()); err == nil && resp.OK {
		t.Fatalf("expected 3rd client blocked while MaxConns=2 slots were busy")
	}

	// After HandshakeTimeout (150ms) reaps c1 and c2, a legitimate WhoAmI must recover and succeed.
	okCtx, okCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer okCancel()
	if resp, err := cli.WhoAmI(okCtx, srv.Addr()); err != nil || !resp.OK {
		t.Fatalf("WhoAmI did not recover after stalled handshakes timed out: resp=%+v err=%v", resp, err)
	}

	// Partial frame dribble must also time out at FrameReadTimeout (150ms).
	tc, err := cli.dial(context.Background(), srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	if _, err := tc.Write([]byte{0, 0, 0, 200, '{', '"'}); err != nil {
		t.Fatal(err)
	}
	_ = tc.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := tc.Read(make([]byte, 1)); err == nil {
		t.Fatalf("expected partial frame read to be closed after FrameReadTimeout")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("server did not close partial frame read before 1s")
	}
}

func TestR7ManifestSessionSecurityMatrix(t *testing.T) {
	srv, cli, issuerPriv, hwPriv, store, _, now := startR7CustomServer(t, func(c *ServerConfig) {
		c.MaxTransferBytes = 4096
		c.MaxTransferSessions = 2
	})
	ctx := context.Background()
	tok, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{
		capability.ScopeFSPut, capability.ScopeDeployBundle,
	}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	chunkA := bytes.Repeat([]byte("X"), 1024)
	chunkBad := bytes.Repeat([]byte("Y"), 1024)
	chunkInflated := bytes.Repeat([]byte("Z"), 2048)
	compA, _ := transfer.CompressChunk(chunkA)
	compBad, _ := transfer.CompressChunk(chunkBad)
	compInflated, _ := transfer.CompressChunk(chunkInflated)

	src := filepath.Join(t.TempDir(), "s1.bin")
	if err := os.WriteFile(src, chunkA, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transfer.BuildManifest(src, 1024)
	if err != nil {
		t.Fatal(err)
	}
	planResp, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:   MethodTransferPlan,
		Scope:    capability.ScopeFSPut,
		Token:    tok,
		Manifest: &m,
	})
	if err != nil || !planResp.OK || planResp.TransferSessionID == "" || planResp.SessionMaxBytes != 1024 {
		t.Fatalf("TransferPlan: resp=%+v err=%v", planResp, err)
	}

	// Missing biometric even WITH valid TransferSessionID must be denied.
	rNoBio, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferPut,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		TransferSessionID: planResp.TransferSessionID,
		ChunkSHA256:       shaHexR7(chunkA),
		ChunkBLAKE3:       blake3.Sum256Hex(chunkA),
		ChunkCompressed:   compA,
	})
	if err != nil || rNoBio.OK {
		t.Fatalf("expected missing bio refused even with valid session ID, got %+v err=%v", rNoBio, err)
	}

	// Undeclared chunk with valid bio & valid session must be refused without touching ChunkStore.
	bio, err := biometric.Sign(hwPriv, "hw-key-r7c", capability.ScopeFSPut, "node-r7c-cli", "node-r7c-srv", m.FileSHA256, now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rUndecl, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferPut,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio,
		TransferSessionID: planResp.TransferSessionID,
		ChunkSHA256:       shaHexR7(chunkBad),
		ChunkBLAKE3:       blake3.Sum256Hex(chunkBad),
		ChunkCompressed:   compBad,
	})
	if err != nil || rUndecl.OK || !strings.Contains(rUndecl.Error, "not declared") {
		t.Fatalf("expected undeclared chunk refused, got %+v err=%v", rUndecl, err)
	}
	if store.Has(shaHexR7(chunkBad)) {
		t.Fatalf("undeclared chunk stored")
	}

	// Inflated compressed payload (> manifest chunk Size) targeting declared chunkSHA256 must fail decompress cap,
	// freeing budget back so genuine chunkA still succeeds!
	rInf, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferPut,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio,
		TransferSessionID: planResp.TransferSessionID,
		ChunkSHA256:       shaHexR7(chunkA),
		ChunkBLAKE3:       blake3.Sum256Hex(chunkA),
		ChunkCompressed:   compInflated,
	})
	if err != nil || rInf.OK || !strings.Contains(rInf.Error, transfer.ErrDecompressOverflow.Error()) {
		t.Fatalf("expected inflated payload refused with ErrDecompressOverflow, got %+v err=%v", rInf, err)
	}

	// Genuine chunkA still fits inside the released session budget.
	rOK, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferPut,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio,
		TransferSessionID: planResp.TransferSessionID,
		ChunkSHA256:       shaHexR7(chunkA),
		ChunkBLAKE3:       blake3.Sum256Hex(chunkA),
		ChunkCompressed:   compA,
	})
	if err != nil || !rOK.OK {
		t.Fatalf("genuine chunkA failed after reservation rollback: %+v err=%v", rOK, err)
	}

	// Duplicate chunkA exceeding 1024-byte budget must be refused.
	rDup, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferPut,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio,
		TransferSessionID: planResp.TransferSessionID,
		ChunkSHA256:       shaHexR7(chunkA),
		ChunkBLAKE3:       blake3.Sum256Hex(chunkA),
		ChunkCompressed:   compA,
	})
	if err != nil || rDup.OK {
		t.Fatalf("expected over-budget duplicate chunk refused, got %+v err=%v", rDup, err)
	}

	// Cross-session biometric replay: plan a 2-chunk manifest m2 (chunkA already present after upload below? Wait: use chunkC+chunkD)
	// so session 2 has the exact same FileSHA256 and a missing chunk -> BioVerifier must return ErrReplayDetected!
	chunkC := bytes.Repeat([]byte("C"), 1024)
	chunkD := bytes.Repeat([]byte("D"), 1024)
	compC, _ := transfer.CompressChunk(chunkC)
	compD, _ := transfer.CompressChunk(chunkD)
	src2 := filepath.Join(t.TempDir(), "s2.bin")
	if err := os.WriteFile(src2, bytes.Join([][]byte{chunkC, chunkD}, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	m2, err := transfer.BuildManifest(src2, 1024)
	if err != nil {
		t.Fatal(err)
	}
	plan2a, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:   MethodTransferPlan,
		Scope:    capability.ScopeFSPut,
		Token:    tok,
		Manifest: &m2,
	})
	if err != nil || !plan2a.OK || plan2a.SessionMaxBytes != 2048 {
		t.Fatalf("plan2a failed: %+v err=%v", plan2a, err)
	}
	bio2, err := biometric.Sign(hwPriv, "hw-key-r7c", capability.ScopeFSPut, "node-r7c-cli", "node-r7c-srv", m2.FileSHA256, now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rPutC, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferPut,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio2,
		TransferSessionID: plan2a.TransferSessionID,
		ChunkSHA256:       shaHexR7(chunkC),
		ChunkBLAKE3:       blake3.Sum256Hex(chunkC),
		ChunkCompressed:   compC,
	})
	if err != nil || !rPutC.OK {
		t.Fatalf("plan2a chunkC put failed: %+v err=%v", rPutC, err)
	}
	// Attempting chunkD on the SAME already-authorized session WITHOUT biometric MUST be refused!
	rChunkDNoBio, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferPut,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		TransferSessionID: plan2a.TransferSessionID,
		ChunkSHA256:       shaHexR7(chunkD),
		ChunkBLAKE3:       blake3.Sum256Hex(chunkD),
		ChunkCompressed:   compD,
	})
	if err != nil || rChunkDNoBio.OK {
		t.Fatalf("expected second chunk without biometric refused even on authorized session, got %+v err=%v", rChunkDNoBio, err)
	}
	// Plan a NEW session (hits MaxTransferSessions=2 ONLY when unused, so verify 3rd session cap first, wait: planResp + plan2a = 2!)
	rSessCap, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:   MethodTransferPlan,
		Scope:    capability.ScopeFSPut,
		Token:    tok,
		Manifest: &m2,
	})
	if err != nil || rSessCap.OK {
		t.Fatalf("expected 3rd transfer session refused over MaxTransferSessions=2, got %+v err=%v", rSessCap, err)
	}
	// Finish committing session 1 (frees a slot) using empty/commit? Wait: planResp has chunkA uploaded! Commit planResp!
	commit1, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferCommit,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio,
		TransferSessionID: planResp.TransferSessionID,
		Manifest:          &m,
		DestRelPath:       "done1.bin",
	})
	if err != nil || !commit1.OK {
		t.Fatalf("commit1 failed: %+v err=%v", commit1, err)
	}
	// Session 1 must be deleted after commit, so a subsequent put referencing it refuses fail-closed.
	rAfterCommit, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferPut,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio2,
		TransferSessionID: planResp.TransferSessionID,
		ChunkSHA256:       shaHexR7(chunkA),
		ChunkBLAKE3:       blake3.Sum256Hex(chunkA),
		ChunkCompressed:   compA,
	})
	if err != nil || rAfterCommit.OK {
		t.Fatalf("expected post-commit TransferPut refused, got %+v err=%v", rAfterCommit, err)
	}
	// Now plan2b for m2 has 1024 missing (chunkD), and reusing bio2 MUST fail with replay!
	plan2b, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:   MethodTransferPlan,
		Scope:    capability.ScopeFSPut,
		Token:    tok,
		Manifest: &m2,
	})
	if err != nil || !plan2b.OK || plan2b.SessionMaxBytes != 1024 {
		t.Fatalf("plan2b failed: %+v err=%v", plan2b, err)
	}
	rReplay, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferPut,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio2,
		TransferSessionID: plan2b.TransferSessionID,
		ChunkSHA256:       shaHexR7(chunkD),
		ChunkBLAKE3:       blake3.Sum256Hex(chunkD),
		ChunkCompressed:   compD,
	})
	if err != nil || rReplay.OK || !strings.Contains(rReplay.Error, "replay") {
		t.Fatalf("expected cross-session biometric replay refused, got %+v err=%v", rReplay, err)
	}
}
