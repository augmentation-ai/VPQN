// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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

type r7Fixture struct {
	now          time.Time
	ca           *cert.CA
	srv          *Server
	cli          *Client
	issuerPub    ed25519.PublicKey
	issuerPriv   ed25519.PrivateKey
	hwPub        ed25519.PublicKey
	hwPriv       ed25519.PrivateKey
	store        *transfer.ChunkStore
	auditPath    string
	transferRoot string
}

func startR7Fixture(t *testing.T) *r7Fixture {
	t.Helper()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	tmp := t.TempDir()
	ca, err := cert.NewCA("r7-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "node-r7-srv", 10*time.Minute, 2*time.Minute, []string{
		capability.ScopeExecReadonly, capability.ScopeFSPut, capability.ScopeDeployBundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-r7-cli", 10*time.Minute, 2*time.Minute, []string{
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
	audPath := filepath.Join(tmp, "audit.jsonl")
	aud, err := audit.Open(audPath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	tRoot := filepath.Join(tmp, "incoming")
	store, err := transfer.OpenChunkStore(filepath.Join(tmp, "chunks"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID:       "node-r7-srv",
		CA:           ca,
		Rotator:      srvRot,
		IssuerPub:    issuerPub,
		BioVerifier:  biometric.NewVerifier(map[string]ed25519.PublicKey{"hw-key-r7": hwPub}, func() time.Time { return now }),
		Audit:        aud,
		ChunkStore:   store,
		TransferRoot: tRoot,
		NowFn:        func() time.Time { return now },
		// r9: the per-source pre-auth cap (default 8) would end this test's silent loopback connections before
		// the 64-slot semaphore does, and a cap equal to DefaultMaxConns (64) still refuses the 65th probe at the
		// per-IP cap, so an unbounded semaphore would go unnoticed (mutant M01). 1024 is well above
		// DefaultMaxConns + 1, so only the semaphore can refuse the 65th connection.
		MaxPreAuthPerIP: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return &r7Fixture{
		now:          now,
		ca:           ca,
		srv:          srv,
		cli:          &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "node-r7-srv"},
		issuerPub:    issuerPub,
		issuerPriv:   issuerPriv,
		hwPub:        hwPub,
		hwPriv:       hwPriv,
		store:        store,
		auditPath:    audPath,
		transferRoot: tRoot,
	}
}

func shaHexR7(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// 1. acceptLoop connection semaphore must bound pre-handshake open connections.
func TestR7ConnSemaphoreBoundsConcurrentHandshakes(t *testing.T) {
	fx := startR7Fixture(t)
	var held []net.Conn
	defer func() {
		for _, c := range held {
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	for i := 0; i < 64; i++ {
		c, err := net.DialTimeout("tcp", fx.srv.Addr(), time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		held = append(held, c)
	}
	// Give acceptLoop a moment to drain all 64 accepted sockets into the semaphore.
	time.Sleep(100 * time.Millisecond)

	blockedCtx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()
	if resp, err := fx.cli.WhoAmI(blockedCtx, fx.srv.Addr()); err == nil && resp.OK {
		t.Fatalf("65th connection completed WhoAmI while 64 silent connections held the semaphore (unbounded acceptLoop)")
	}

	// Releasing one slot must let a legitimate request proceed immediately.
	_ = held[0].Close()
	held[0] = nil
	okCtx, okCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer okCancel()
	if resp, err := fx.cli.WhoAmI(okCtx, fx.srv.Addr()); err != nil || !resp.OK {
		t.Fatalf("WhoAmI failed after freeing one semaphore slot: resp=%+v err=%v", resp, err)
	}
}

// 2. TLS-handshake deadline must reap stalled raw TCP connections before Server.Close.
func TestR7StalledTLSHandshakeTimesOut(t *testing.T) {
	fx := startR7Fixture(t)
	c, err := net.DialTimeout("tcp", fx.srv.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	_ = c.SetReadDeadline(time.Now().Add(4500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err == nil {
		t.Fatalf("server kept stalled pre-handshake connection alive")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("server failed to close stalled TLS handshake within 4.5s (no handshake timeout)")
	}
}

// 3. per-frame read deadline must reap partial/idle post-handshake frames AND readFrame itself must enforce a deadline.
func TestR7StalledFrameReadTimesOutAndReadFrameEnforcesDeadline(t *testing.T) {
	fx := startR7Fixture(t)
	conn, err := fx.cli.dial(context.Background(), fx.srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{0, 0}); err != nil {
		t.Fatal(err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(7500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatalf("server kept stalled post-handshake frame connection alive")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("server failed to close stalled post-handshake frame within 7.5s (no frame read deadline)")
	}

	// Direct readFrame unit check on an idle pipe: readFrame itself must apply a read deadline.
	sConn, cConn := net.Pipe()
	defer sConn.Close()
	defer cConn.Close()
	done := make(chan error, 1)
	go func() {
		var req Request
		done <- readFrame(sConn, &req)
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("readFrame returned nil on stalled pipe")
		}
	case <-time.After(7500 * time.Millisecond):
		t.Fatalf("readFrame blocked without an internal read deadline")
	}
}

// 4. handleTransferPut must enforce s.authorize() (biometric step-up) and a byte-capped manifest session.
func TestR7TransferPutRequiresAuthorizeAndManifestQuota(t *testing.T) {
	fx := startR7Fixture(t)
	ctx := context.Background()
	tok, err := capability.Mint(fx.issuerPriv, "op", "node-r7-cli", "node-r7-srv", []string{
		capability.ScopeFSPut, capability.ScopeDeployBundle,
	}, fx.now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	chunk1 := bytes.Repeat([]byte("A"), 2048)
	chunkB := bytes.Repeat([]byte("B"), 2048)
	chunk2 := bytes.Repeat([]byte("C"), 2048)
	comp1, err := transfer.CompressChunk(chunk1)
	if err != nil {
		t.Fatal(err)
	}
	compB, err := transfer.CompressChunk(chunkB)
	if err != nil {
		t.Fatal(err)
	}

	// (a) Direct TransferPut without biometric MUST be denied and never write chunk1 to store.
	rNoBio, err := fx.cli.rpc(ctx, fx.srv.Addr(), Request{
		Method:          MethodTransferPut,
		Scope:           capability.ScopeFSPut,
		Token:           tok,
		ChunkSHA256:     shaHexR7(chunk1),
		ChunkBLAKE3:     blake3.Sum256Hex(chunk1),
		ChunkCompressed: comp1,
	})
	if err != nil || rNoBio.OK || !strings.Contains(rNoBio.Error, ErrBiometricMissing.Error()) {
		t.Errorf("(a) expected TransferPut without biometric refused with ErrBiometricMissing, got resp=%+v err=%v", rNoBio, err)
	}
	if fx.store.Has(shaHexR7(chunk1)) {
		t.Errorf("(a) chunk1 written to store without biometric authorization")
	}

	// (b) Direct TransferPut WITH valid biometric but NO manifest session MUST be refused without writing chunkB.
	bioDirect, err := biometric.Sign(fx.hwPriv, "hw-key-r7", capability.ScopeFSPut, "node-r7-cli", "node-r7-srv", shaHexR7(chunkB), fx.now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rNoSess, err := fx.cli.rpc(ctx, fx.srv.Addr(), Request{
		Method:          MethodTransferPut,
		Scope:           capability.ScopeFSPut,
		Token:           tok,
		Biometric:       &bioDirect,
		ChunkSHA256:     shaHexR7(chunkB),
		ChunkBLAKE3:     blake3.Sum256Hex(chunkB),
		ChunkCompressed: compB,
	})
	if err != nil || rNoSess.OK {
		t.Errorf("(b) expected TransferPut without manifest session refused, got resp=%+v err=%v", rNoSess, err)
	}
	if fx.store.Has(shaHexR7(chunkB)) {
		t.Errorf("(b) chunkB written to store without manifest session")
	}

	// (c) Manifest exceeding DefaultMaxTransferBytes (64 MiB) must be refused at TransferPlan.
	var bigChunks []transfer.ChunkSpec
	var off int64
	chunkSz := 512 * 1024
	for i := 0; i < 130; i++ { // 65 MiB > 64 MiB
		bigChunks = append(bigChunks, transfer.ChunkSpec{
			Index:  i,
			Offset: off,
			Size:   chunkSz,
			SHA256: strings.Repeat("a", 64),
		})
		off += int64(chunkSz)
	}
	bigManifest := transfer.Manifest{
		FileName:   "huge.bin",
		FileSize:   off,
		ChunkSize:  chunkSz,
		FileSHA256: strings.Repeat("b", 64),
		Chunks:     bigChunks,
	}
	rBig, err := fx.cli.rpc(ctx, fx.srv.Addr(), Request{
		Method:   MethodTransferPlan,
		Scope:    capability.ScopeFSPut,
		Token:    tok,
		Manifest: &bigManifest,
	})
	if err != nil || rBig.OK {
		t.Errorf("(c) expected oversized (>64MiB) manifest refused at TransferPlan, got resp=%+v err=%v", rBig, err)
	}

	// (d) Positive multi-chunk control: TransferFile succeeds end-to-end with one biometric assertion.
	src2 := filepath.Join(t.TempDir(), "two.bin")
	payload2 := bytes.Join([][]byte{chunk1, chunk2}, nil)
	if err := os.WriteFile(src2, payload2, 0o600); err != nil {
		t.Fatal(err)
	}
	bioControl, err := biometric.Sign(fx.hwPriv, "hw-key-r7", capability.ScopeDeployBundle, "node-r7-cli", "node-r7-srv", shaHexR7(payload2), fx.now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cResp, upCnt, err := fx.cli.TransferFile(ctx, fx.srv.Addr(), tok, &bioControl, capability.ScopeDeployBundle, src2, "ok/two.bin", 2048)
	if err != nil || !cResp.OK || upCnt == 0 {
		t.Fatalf("(d) control TransferFile failed: resp=%+v uploaded=%d err=%v", cResp, upCnt, err)
	}
	got, err := os.ReadFile(filepath.Join(fx.transferRoot, "ok/two.bin"))
	if err != nil || !bytes.Equal(got, payload2) {
		t.Fatalf("(d) assembled file mismatch: err=%v", err)
	}
}
