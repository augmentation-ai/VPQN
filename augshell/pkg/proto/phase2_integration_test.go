// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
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
	"github.com/augmentation-ai/augshell/pkg/sandbox"
	"github.com/augmentation-ai/augshell/pkg/transfer"
	"github.com/augmentation-ai/augshell/pkg/vault"
)

func TestPhase2EndToEndVaultSandboxMultiplexBLAKE3AndResume(t *testing.T) {
	now := time.Date(2026, 12, 8, 20, 10, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	ca, err := cert.NewCA("augshell-phase2-ca", nowFn)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bioPub, bioPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Start local AF_UNIX augvaultd broker.
	sockDir, err := os.MkdirTemp("", "p2v")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "vault.sock")
	vSrv, err := vault.StartUnix(sockPath, vault.ServerConfig{
		Grants: []vault.Grant{{
			Name: "client-phase2", Token: "phase2-e2e-vault-token-1234567890", CallerNodeID: "node-client-01",
			TargetNodeIDs: []string{"node-server-01"},
			Scopes:        []string{capability.ScopeFSRead, capability.ScopeFSPut, capability.ScopeExecReadonly},
		}},
		CA:       ca,
		BioKeyID: "hw-keystore-phase2",
		BioPriv:  bioPriv,
		NowFn:    nowFn,
		Approver: func(_ context.Context, req vault.BiometricApproveRequest) (bool, error) {
			return req.TargetNodeID == "node-server-01", nil
		},
	})
	if err != nil {
		t.Fatalf("vault.StartUnix: %v", err)
	}
	defer vSrv.Close()

	vClient, err := vault.NewUnixClient(sockPath, "phase2-e2e-vault-token-1234567890")
	if err != nil {
		t.Fatal(err)
	}

	// Mint ephemeral certs via vault broker (verifies vault mint-cert E2E).
	_, leafCheck, err := vClient.MintTLSCert(context.Background(), "node-client-01", 10*time.Minute, []string{capability.ScopeFSRead, capability.ScopeFSPut})
	if err != nil {
		t.Fatalf("MintTLSCert: %v", err)
	}
	if _, err := ca.VerifyLeaf(leafCheck, "node-client-01"); err != nil {
		t.Fatalf("VerifyLeaf minted via vault: %v", err)
	}

	// Prepare sandboxed filesystem and execution sandbox for augshelld.
	jailRoot := filepath.Join(t.TempDir(), "sandbox-root")
	if err := os.MkdirAll(jailRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(t.TempDir(), "outside-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("never-readable"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jailRoot, "config.json"), []byte(`{"env":"lab"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(jailRoot, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	cfs, err := sandbox.OpenConfinedFS(jailRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer cfs.Close()

	auditPath := filepath.Join(t.TempDir(), "phase2-audit.jsonl")
	aud, err := audit.Open(auditPath, nowFn)
	if err != nil {
		t.Fatal(err)
	}
	chunkStore, err := transfer.OpenChunkStore(filepath.Join(t.TempDir(), "chunks"))
	if err != nil {
		t.Fatal(err)
	}
	transferRoot := filepath.Join(t.TempDir(), "incoming")

	srvRot, err := cert.NewAutoRotator(ca, "node-server-01", 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatal(err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-client-01", 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID:       "node-server-01",
		CA:           ca,
		Rotator:      srvRot,
		IssuerPub:    issuerPub,
		BioVerifier:  biometric.NewVerifier(map[string]ed25519.PublicKey{"hw-keystore-phase2": bioPub}, nowFn),
		Audit:        aud,
		ChunkStore:   chunkStore,
		TransferRoot: transferRoot,
		SandboxFS:    cfs,
		ExecSandbox: &sandbox.ExecSandbox{
			WorkDir:        jailRoot,
			Timeout:        2 * time.Second,
			MaxOutputBytes: 4096,
		},
		NowFn: nowFn,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	client := &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "node-server-01"}

	// 1. Confined fs.read: valid file returns dual SHA-256 + BLAKE3; symlink & traversal fail closed.
	readTok, err := capability.Mint(issuerPriv, "agent:operator-01", "node-client-01", "node-server-01", []string{capability.ScopeFSRead, capability.ScopeExecReadonly, capability.ScopeFSPut}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	fsResp, err := client.FSRead(context.Background(), srv.Addr(), readTok, "config.json", 4096)
	if err != nil || !fsResp.OK || string(fsResp.FileData) != `{"env":"lab"}` {
		t.Fatalf("FSRead config.json failed: resp=%+v err=%v", fsResp, err)
	}
	if fsResp.FileBLAKE3 != blake3.Sum256Hex(fsResp.FileData) {
		t.Fatalf("FSRead FileBLAKE3 mismatch: %s", fsResp.FileBLAKE3)
	}
	symResp, err := client.FSRead(context.Background(), srv.Addr(), readTok, "escape.txt", 4096)
	if err != nil || symResp.OK {
		t.Fatalf("FSRead symlink should fail closed, got resp=%+v err=%v", symResp, err)
	}
	travResp, err := client.FSRead(context.Background(), srv.Addr(), readTok, "../outside-secret.txt", 4096)
	if err != nil || travResp.OK {
		t.Fatalf("FSRead traversal should fail closed, got resp=%+v err=%v", travResp, err)
	}

	// 2. Sandboxed exec.readonly: uname succeeds, sh -c refused by sandbox allowlist.
	execOK, err := client.Exec(context.Background(), srv.Addr(), readTok, nil, capability.ScopeExecReadonly, []string{"uname", "-s"})
	if err != nil || !execOK.OK || strings.TrimSpace(execOK.Stdout) == "" {
		t.Fatalf("ExecSandbox uname failed: resp=%+v err=%v", execOK, err)
	}
	execBad, err := client.Exec(context.Background(), srv.Addr(), readTok, nil, capability.ScopeExecReadonly, []string{"sh", "-c", "id"})
	if err != nil || execBad.OK {
		t.Fatalf("ExecSandbox should refuse sh -c, got resp=%+v err=%v", execBad, err)
	}

	// 3. Parallel multiplexed BLAKE3+SHA256 upload with simulated Wi-Fi -> 5G drop & seamless resume.
	srcFile := filepath.Join(t.TempDir(), "release-bundle.bin")
	chunkA := bytes.Repeat([]byte("chunkA-0123456789"), 256)
	chunkB := bytes.Repeat([]byte("chunkB-abcdefghij"), 256)
	chunkC := bytes.Repeat([]byte("chunkC-klmnopqrst"), 256)
	chunkD := bytes.Repeat([]byte("chunkD-uvwxyz9876"), 256)
	chunkE := bytes.Repeat([]byte("chunkE-5555555555"), 256)
	// Include a duplicate chunkA to prove delta-dedupe + 5 unique chunks total.
	payload := bytes.Join([][]byte{chunkA, chunkB, chunkA, chunkC, chunkD, chunkE}, nil)
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transfer.BuildManifest(srcFile, len(chunkA))
	if err != nil {
		t.Fatal(err)
	}

	// Transfer without biometric step-up MUST refuse cleanly with zero chunks uploaded.
	denyResp, upNoBio, _ := client.TransferFileParallel(context.Background(), srv.Addr(), readTok, nil, capability.ScopeFSPut, srcFile, "releases/bundle.bin", len(chunkA), 4, 2)
	if denyResp.OK || upNoBio != 0 {
		t.Fatalf("expected fs.put without biometric refused before chunk upload, got resp=%+v up=%d", denyResp, upNoBio)
	}

	// First authorized attempt simulates Wi-Fi drop after 2 chunks.
	bioAttempt1, err := vClient.RequestBiometricStepUp(context.Background(), vault.BiometricApproveRequest{
		Scope:        capability.ScopeFSPut,
		CallerNodeID: "node-client-01",
		TargetNodeID: "node-server-01",
		TargetSHA256: m.FileSHA256,
		TTLSeconds:   45,
		Reason:       "phase2 parallel transfer attempt 1",
	})
	if err != nil {
		t.Fatalf("RequestBiometricStepUp attempt 1: %v", err)
	}
	_, up1, err := client.TransferFileParallel(context.Background(), srv.Addr(), readTok, &bioAttempt1, capability.ScopeFSPut, srcFile, "releases/bundle.bin", len(chunkA), 4, 2)
	if !errors.Is(err, transfer.ErrTransferInterrupted) || up1 != 2 {
		t.Fatalf("expected ErrTransferInterrupted after 2 chunks, got up=%d err=%v", up1, err)
	}

	// Obtain fresh 60s biometric assertion from local vault broker for commit.
	bioAssert, err := vClient.RequestBiometricStepUp(context.Background(), vault.BiometricApproveRequest{
		Scope:        capability.ScopeFSPut,
		CallerNodeID: "node-client-01",
		TargetNodeID: "node-server-01",
		TargetSHA256: m.FileSHA256,
		TTLSeconds:   45,
		Reason:       "phase2 parallel transfer resume",
	})
	if err != nil {
		t.Fatalf("RequestBiometricStepUp: %v", err)
	}

	// Resume on 5G with 4 parallel multiplexed streams: only remaining 3 unique chunks uploaded!
	commitResp, up2, err := client.TransferFileParallel(context.Background(), srv.Addr(), readTok, &bioAssert, capability.ScopeFSPut, srcFile, "releases/bundle.bin", len(chunkA), 4, 0)
	if err != nil || !commitResp.OK {
		t.Fatalf("resume TransferFileParallel failed: resp=%+v err=%v", commitResp, err)
	}
	if up2 != 3 {
		t.Fatalf("expected exactly 3 resumed chunks uploaded (5 unique - 2 prior), got %d", up2)
	}
	if commitResp.FileBLAKE3 != m.FileBLAKE3 || commitResp.FileSHA256 != m.FileSHA256 {
		t.Fatalf("dual hash mismatch on commit: resp=%+v want sha=%s b3=%s", commitResp, m.FileSHA256, m.FileBLAKE3)
	}
	assembled, err := os.ReadFile(filepath.Join(transferRoot, "releases/bundle.bin"))
	if err != nil || !bytes.Equal(assembled, payload) {
		t.Fatalf("assembled file content mismatch")
	}

	// 4. Verify audit chain and forward head receipt to vault broker.
	count, headHash, err := audit.VerifyChain(auditPath)
	if err != nil || count < 6 || headHash != commitResp.AuditHash {
		t.Fatalf("VerifyChain failed: count=%d head=%s want=%s err=%v", count, headHash, commitResp.AuditHash, err)
	}
	ack, err := vClient.PushAuditReceipt(context.Background(), audit.Entry{
		Seq:          commitResp.AuditSeq,
		Hash:         commitResp.AuditHash,
		CallerNodeID: "node-client-01",
		TargetNodeID: "node-server-01",
		Scope:        capability.ScopeFSPut,
		Decision:     "ALLOW",
	})
	if err != nil || !ack.Accepted {
		t.Fatalf("PushAuditReceipt failed: ack=%+v err=%v", ack, err)
	}
}
