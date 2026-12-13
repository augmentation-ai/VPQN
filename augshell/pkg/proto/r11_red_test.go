// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/blake3"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/pq"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

func r11SignAndPutSingleChunk(t *testing.T, fx *r7Fixture, tok capability.Token, payload []byte) (string, transfer.Manifest, biometric.Assertion) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "src.bin")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transfer.BuildManifest(src, 64*1024)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	plan, err := fx.cli.rpc(ctx, fx.srv.Addr(), Request{
		Method:   MethodTransferPlan,
		Scope:    capability.ScopeFSPut,
		Token:    tok,
		Manifest: &m,
	})
	if err != nil || !plan.OK {
		t.Fatalf("plan failed: %+v err=%v", plan, err)
	}
	bio, err := biometric.Sign(fx.hwPriv, "hw-key-r7", capability.ScopeFSPut, "node-r7-cli", "node-r7-srv", m.FileSHA256, fx.now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range m.Chunks {
		raw := payload[ch.Offset : ch.Offset+int64(ch.Size)]
		comp, err := transfer.CompressChunk(raw)
		if err != nil {
			t.Fatal(err)
		}
		put, err := fx.cli.rpc(ctx, fx.srv.Addr(), Request{
			Method:            MethodTransferPut,
			Scope:             capability.ScopeFSPut,
			Token:             tok,
			Biometric:         &bio,
			TransferSessionID: plan.TransferSessionID,
			ChunkSHA256:       ch.SHA256,
			ChunkBLAKE3:       ch.BLAKE3,
			ChunkCompressed:   comp,
		})
		if err != nil || !put.OK {
			t.Fatalf("put failed: %+v err=%v", put, err)
		}
	}
	return plan.TransferSessionID, m, bio
}

// 1. Symlink parent directory inside TransferRoot must NOT allow writing outside TransferRoot.
func TestR11RedTransferCommitSymlinkParentTraversal(t *testing.T) {
	fx := startR7Fixture(t)
	outsideDir := t.TempDir()
	if err := os.MkdirAll(fx.transferRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(fx.transferRoot, "escape")); err != nil {
		t.Fatal(err)
	}
	tok, err := capability.Mint(fx.issuerPriv, "op", "node-r7-cli", "node-r7-srv", []string{capability.ScopeFSPut}, fx.now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("symlink-escape-payload")
	sessID, m, bio := r11SignAndPutSingleChunk(t, fx, tok, payload)

	resp, err := fx.cli.rpc(context.Background(), fx.srv.Addr(), Request{
		Method:            MethodTransferCommit,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio,
		TransferSessionID: sessID,
		Manifest:          &m,
		DestRelPath:       "escape/pwned.txt",
	})
	if err != nil {
		t.Fatalf("rpc err: %v", err)
	}
	if resp.OK {
		t.Fatalf("TransferCommit wrote through symlinked parent directory: %+v", resp)
	}
	if _, statErr := os.Stat(filepath.Join(outsideDir, "pwned.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("outside file created via symlink parent escape! statErr=%v", statErr)
	}
}

// 2. DestRelPath must refuse .chunks collision, control bytes, and backslashes.
func TestR11RedTransferCommitChunksCollisionAndControlChars(t *testing.T) {
	fx := startR7Fixture(t)
	tok, err := capability.Mint(fx.issuerPriv, "op", "node-r7-cli", "node-r7-srv", []string{capability.ScopeFSPut}, fx.now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("bad-dest-rel-payload")
	_, m, _ := r11SignAndPutSingleChunk(t, fx, tok, payload)

	for _, bad := range []string{".chunks/evil.chunk", "sub/bad\nname.txt", `sub\evil.txt`} {
		bio, err := biometric.Sign(fx.hwPriv, "hw-key-r7", capability.ScopeFSPut, "node-r7-cli", "node-r7-srv", m.FileSHA256, fx.now, 60*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := fx.cli.rpc(context.Background(), fx.srv.Addr(), Request{
			Method:      MethodTransferCommit,
			Scope:       capability.ScopeFSPut,
			Token:       tok,
			Biometric:   &bio,
			Manifest:    &m,
			DestRelPath: bad,
		})
		if err != nil {
			t.Fatalf("rpc(%q) err: %v", bad, err)
		}
		if resp.OK {
			t.Fatalf("TransferCommit accepted unsafe DestRelPath %q: %+v", bad, resp)
		}
	}
}

// 3. Hardlinked destination target (nlink != 1) inside TransferRoot must be refused.
func TestR11RedTransferCommitHardlinkTargetRefused(t *testing.T) {
	fx := startR7Fixture(t)
	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("keep-intact"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fx.transferRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outsideFile, filepath.Join(fx.transferRoot, "hard.txt")); err != nil {
		t.Fatal(err)
	}
	tok, err := capability.Mint(fx.issuerPriv, "op", "node-r7-cli", "node-r7-srv", []string{capability.ScopeFSPut}, fx.now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	sessID, m, bio := r11SignAndPutSingleChunk(t, fx, tok, []byte("overwrite-hardlink"))
	resp, err := fx.cli.rpc(context.Background(), fx.srv.Addr(), Request{
		Method:            MethodTransferCommit,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio,
		TransferSessionID: sessID,
		Manifest:          &m,
		DestRelPath:       "hard.txt",
	})
	if err != nil {
		t.Fatalf("rpc err: %v", err)
	}
	if resp.OK {
		t.Fatalf("TransferCommit accepted hardlinked target inside TransferRoot: %+v", resp)
	}
}

// 4. Direct TransferCommit with an oversized manifest (> MaxTransferBytes) must be refused.
func TestR11RedTransferCommitOversizedManifestRefused(t *testing.T) {
	srv, cli, issuerPriv, hwPriv, _, tRoot, now := startR7CustomServer(t, func(c *ServerConfig) {
		c.MaxTransferBytes = 4096
	})
	tok, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeFSPut}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("Q"), 1024)
	comp, _ := transfer.CompressChunk(chunk)
	src := filepath.Join(t.TempDir(), "one.bin")
	if err := os.WriteFile(src, chunk, 0o600); err != nil {
		t.Fatal(err)
	}
	m1, err := transfer.BuildManifest(src, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	plan, err := cli.rpc(ctx, srv.Addr(), Request{Method: MethodTransferPlan, Scope: capability.ScopeFSPut, Token: tok, Manifest: &m1})
	if err != nil || !plan.OK {
		t.Fatalf("plan: %+v err=%v", plan, err)
	}
	bio1, err := biometric.Sign(hwPriv, "hw-key-r7c", capability.ScopeFSPut, "node-r7c-cli", "node-r7c-srv", m1.FileSHA256, now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	put, err := cli.rpc(ctx, srv.Addr(), Request{
		Method: MethodTransferPut, Scope: capability.ScopeFSPut, Token: tok, Biometric: &bio1,
		TransferSessionID: plan.TransferSessionID, ChunkSHA256: shaHexR7(chunk), ChunkBLAKE3: blake3.Sum256Hex(chunk), ChunkCompressed: comp,
	})
	if err != nil || !put.OK {
		t.Fatalf("put: %+v err=%v", put, err)
	}

	// Now craft an 8 KiB manifest (8x identical 1 KiB chunk) exceeding MaxTransferBytes=4096 and send TransferCommit directly.
	var chunks []transfer.ChunkSpec
	var whole []byte
	for i := 0; i < 8; i++ {
		chunks = append(chunks, transfer.ChunkSpec{
			Index:  i,
			Offset: int64(i * 1024),
			Size:   1024,
			SHA256: shaHexR7(chunk),
			BLAKE3: blake3.Sum256Hex(chunk),
		})
		whole = append(whole, chunk...)
	}
	bigSHA := sha256.Sum256(whole)
	bigManifest := transfer.Manifest{
		FileName:   "oversized.bin",
		FileSize:   8192,
		ChunkSize:  1024,
		FileSHA256: hex.EncodeToString(bigSHA[:]),
		FileBLAKE3: blake3.Sum256Hex(whole),
		Chunks:     chunks,
	}
	bioBig, err := biometric.Sign(hwPriv, "hw-key-r7c", capability.ScopeFSPut, "node-r7c-cli", "node-r7c-srv", bigManifest.FileSHA256, now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:      MethodTransferCommit,
		Scope:       capability.ScopeFSPut,
		Token:       tok,
		Biometric:   &bioBig,
		Manifest:    &bigManifest,
		DestRelPath: "oversized.bin",
	})
	if err != nil {
		t.Fatalf("rpc err: %v", err)
	}
	if resp.OK {
		t.Fatalf("TransferCommit accepted 8192B manifest exceeding MaxTransferBytes=4096: %+v", resp)
	}
	if _, statErr := os.Stat(filepath.Join(tRoot, "oversized.bin")); !os.IsNotExist(statErr) {
		t.Fatalf("oversized file written despite MaxTransferBytes=4096")
	}
}

// 5. When RequireDualBLAKE3 is enabled, TransferPut must refuse chunks with empty ChunkBLAKE3.
func TestR11RedTransferPutRequireDualBLAKE3RejectsEmptyChunkBLAKE3(t *testing.T) {
	srv, cli, issuerPriv, hwPriv, store, _, now := startR7CustomServer(t, func(c *ServerConfig) {
		c.RequireDualBLAKE3 = true
	})
	tok, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeFSPut}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("D"), 1024)
	comp, _ := transfer.CompressChunk(chunk)
	src := filepath.Join(t.TempDir(), "dual.bin")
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
	put, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:            MethodTransferPut,
		Scope:             capability.ScopeFSPut,
		Token:             tok,
		Biometric:         &bio,
		TransferSessionID: plan.TransferSessionID,
		ChunkSHA256:       shaHexR7(chunk),
		ChunkBLAKE3:       "",
		ChunkCompressed:   comp,
	})
	if err != nil {
		t.Fatalf("rpc err: %v", err)
	}
	if put.OK {
		t.Fatalf("TransferPut accepted empty ChunkBLAKE3 when RequireDualBLAKE3=true")
	}
	if store.Has(shaHexR7(chunk)) {
		t.Fatalf("chunk stored despite missing BLAKE3 in RequireDualBLAKE3 mode")
	}
}

// 6. Client.rpc must bound writes using ctx deadline / cancellation instead of blocking forever on a stalled peer.
func TestR11RedClientRPCWriteDeadlineAndCtxCancelWakeup(t *testing.T) {
	fx := startR7Fixture(t)
	stallLn, err := tls.Listen("tcp", "127.0.0.1:0", pq.ServerTLSConfig(fx.ca, fx.srv.cfg.CertProvider))
	if err != nil {
		t.Fatal(err)
	}
	defer stallLn.Close()

	hold := make(chan struct{})
	defer close(hold)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := stallLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tc := c.(*tls.Conn)
		_ = tc.Handshake()
		if rawConn, ok := tc.NetConn().(syscall.Conn); ok {
			if sc, err := rawConn.SyscallConn(); err == nil {
				_ = sc.Control(func(fd uintptr) {
					_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
				})
			}
		}
		<-hold
	}()

	tok, err := capability.Mint(fx.issuerPriv, "op", "node-r7-cli", "node-r7-srv", []string{capability.ScopeExecReadonly}, fx.now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	bigArg := strings.Repeat("W", 4*1024*1024)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := fx.cli.Exec(ctx, stallLn.Addr().String(), tok, nil, capability.ScopeExecReadonly, []string{"echo", bigArg})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected stalled write error, got nil")
		}
		if el := time.Since(start); el > 1500*time.Millisecond {
			t.Fatalf("Client.Exec write took %v despite 200ms ctx deadline", el)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Client.rpc writeFrame blocked past 2s ignoring 200ms ctx deadline")
	}
}

// 7. Interrupted/failed TransferFileParallel calls must tear down their server transfer session cleanly
// so repeated VPQN drops never exhaust MaxSessionsPerToken.
func TestR11RedTransferSessionReapingAndTeardownOnAbort(t *testing.T) {
	srv, cli, issuerPriv, hwPriv, _, _, now := startR7CustomServer(t, func(c *ServerConfig) {
		c.MaxSessionsPerToken = 2
	})
	tok, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeFSPut}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var chunksBuf [][]byte
	for i := 0; i < 6; i++ {
		chunksBuf = append(chunksBuf, bytes.Repeat([]byte{byte('A' + i)}, 1024))
	}
	payload := bytes.Join(chunksBuf, nil)
	src := filepath.Join(t.TempDir(), "resumable.bin")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transfer.BuildManifest(src, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		bio, err := biometric.Sign(hwPriv, "hw-key-r7c", capability.ScopeFSPut, "node-r7c-cli", "node-r7c-srv", m.FileSHA256, now, 60*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		// Upload 1 chunk and simulate VPQN drop (first run sends 1, later runs may have 1 missing so send 0/interrupt).
		_, _, _ = cli.TransferFileParallel(ctx, srv.Addr(), tok, &bio, capability.ScopeFSPut, src, "res.bin", 1024, 1, 1)
	}
	bioFinal, err := biometric.Sign(hwPriv, "hw-key-r7c", capability.ScopeFSPut, "node-r7c-cli", "node-r7c-srv", m.FileSHA256, now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, _, err := cli.TransferFileParallel(ctx, srv.Addr(), tok, &bioFinal, capability.ScopeFSPut, src, "res.bin", 1024, 1, 0)
	if err != nil || !resp.OK {
		t.Fatalf("5th TransferFileParallel failed after interrupted drops (leaked sessions): resp=%+v err=%v", resp, err)
	}
}

// 8. Client reconnects transparently over a transient VPQN relay/TCP drop on idempotent RPCs
// (both pre-handshake dial drop and post-handshake mid-RPC drop).
func TestR11RedVPQNReconnectOnTransientDrop(t *testing.T) {
	fx := startR7Fixture(t)
	flakyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer flakyLn.Close()

	var mu sync.Mutex
	connNum := 0
	go func() {
		for {
			c, err := flakyLn.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connNum++
			n := connNum
			mu.Unlock()
			if n == 1 {
				// First connection simulates a pre-handshake VPQN relay drop.
				_ = c.Close()
				continue
			}
			if n == 2 {
				// Second connection completes PQ-mTLS handshake, then drops mid-RPC before replying.
				go func(raw net.Conn) {
					defer raw.Close()
					tc := tls.Server(raw, pq.ServerTLSConfig(fx.ca, fx.srv.cfg.CertProvider))
					if err := tc.Handshake(); err == nil {
						buf := make([]byte, 128)
						_, _ = tc.Read(buf)
					}
					if nc := tc.NetConn(); nc != nil {
						_ = nc.Close()
					}
				}(c)
				continue
			}
			go func(src net.Conn) {
				defer src.Close()
				dst, err := net.DialTimeout("tcp", fx.srv.Addr(), time.Second)
				if err != nil {
					return
				}
				defer dst.Close()
				go func() { _, _ = io.Copy(dst, src); _ = dst.Close() }()
				_, _ = io.Copy(src, dst)
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := fx.cli.WhoAmI(ctx, flakyLn.Addr().String())
	if err != nil || !resp.OK {
		t.Fatalf("expected WhoAmI to recover over transient VPQN connection drop, got resp=%+v err=%v", resp, err)
	}
}
