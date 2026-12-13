// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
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
	"github.com/augmentation-ai/augshell/pkg/fleet"
	"github.com/augmentation-ai/augshell/pkg/sandbox"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

func TestFormatCurveIDAndWhoAmIMeasuredCurve(t *testing.T) {
	cases := []struct {
		id   tls.CurveID
		want string
	}{
		{tls.X25519MLKEM768, "X25519MLKEM768"},
		{tls.CurveID(0x11ec), "X25519MLKEM768"},
		{tls.X25519, "X25519"},
		{tls.CurveP256, "P-256"},
		{tls.CurveP384, "P-384"},
		{tls.CurveP521, "P-521"},
		{tls.CurveID(0), "CurveID(0x0000)"},
		{tls.CurveID(0x9999), "CurveID(0x9999)"},
	}
	for _, tc := range cases {
		if got := FormatCurveID(tc.id); got != tc.want {
			t.Fatalf("FormatCurveID(0x%04x) = %q, want %q", uint16(tc.id), got, tc.want)
		}
	}

	now := time.Now().UTC()
	ca, err := cert.NewCA("augshell-curve-ca", func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "node-curve-srv", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatalf("srvRot: %v", err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-curve-cli", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatalf("cliRot: %v", err)
	}
	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID:  "node-curve-srv",
		CA:      ca,
		Rotator: srvRot,
		NowFn:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	cli := &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "node-curve-srv"}
	resp, err := cli.WhoAmI(context.Background(), srv.Addr())
	if err != nil {
		t.Fatalf("WhoAmI: %v", err)
	}
	if !resp.OK || resp.PQCurve != "X25519MLKEM768" || resp.PeerNodeID != "node-curve-cli" {
		t.Fatalf("unexpected WhoAmI response: %+v", resp)
	}
}

func TestPQMTLSRequireDualBLAKE3Enforcement(t *testing.T) {
	now := time.Now().UTC()
	ca, err := cert.NewCA("augshell-dual-ca", func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "node-dual-srv", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatalf("srvRot: %v", err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-dual-cli", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatalf("cliRot: %v", err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bioVer := biometric.NewVerifier(map[string]ed25519.PublicKey{"hw-key": hwPub}, func() time.Time { return now })

	tmp := t.TempDir()
	store, err := transfer.OpenChunkStore(filepath.Join(tmp, "chunks"))
	if err != nil {
		t.Fatal(err)
	}
	transferRoot := filepath.Join(tmp, "dest")
	if err := os.MkdirAll(transferRoot, 0o700); err != nil {
		t.Fatal(err)
	}

	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID:            "node-dual-srv",
		CA:                ca,
		Rotator:           srvRot,
		IssuerPub:         issuerPub,
		BioVerifier:       bioVer,
		ChunkStore:        store,
		TransferRoot:      transferRoot,
		RequireDualBLAKE3: true,
		NowFn:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	payload := bytes.Repeat([]byte("AUGSHELL-PHASE4-DUAL-BLAKE3-WIRE-TEST-"), 2048)
	srcPath := filepath.Join(tmp, "payload.bin")
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := transfer.BuildManifest(srcPath, 64*1024)
	if err != nil {
		t.Fatal(err)
	}

	tok, err := capability.Mint(issuerPriv, "op", "node-dual-cli", "node-dual-srv", []string{capability.ScopeFSPut}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	cli := &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "node-dual-srv"}
	ctx := context.Background()

	// Upload all chunks over PQ-mTLS within an authorized byte-capped manifest session.
	planResp, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:   MethodTransferPlan,
		Scope:    capability.ScopeFSPut,
		Token:    tok,
		Manifest: &manifest,
	})
	if err != nil || !planResp.OK || planResp.TransferSessionID == "" {
		t.Fatalf("MethodTransferPlan failed: resp=%+v err=%v", planResp, err)
	}
	bioUpload, err := biometric.Sign(hwPriv, "hw-key", capability.ScopeFSPut, "node-dual-cli", "node-dual-srv", manifest.FileSHA256, now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range manifest.Chunks {
		raw := payload[ch.Offset : ch.Offset+int64(ch.Size)]
		comp, err := transfer.CompressChunk(raw)
		if err != nil {
			t.Fatal(err)
		}
		putResp, err := cli.rpc(ctx, srv.Addr(), Request{
			Method:            MethodTransferPut,
			Scope:             capability.ScopeFSPut,
			Token:             tok,
			Biometric:         &bioUpload,
			TransferSessionID: planResp.TransferSessionID,
			ChunkSHA256:       ch.SHA256,
			ChunkBLAKE3:       ch.BLAKE3,
			ChunkCompressed:   comp,
		})
		if err != nil || !putResp.OK {
			t.Fatalf("MethodTransferPut failed: resp=%+v err=%v", putResp, err)
		}
	}

	// 1. Commit with empty FileBLAKE3 MUST be refused over PQ-mTLS when RequireDualBLAKE3=true.
	noB3Manifest := manifest
	noB3Manifest.FileBLAKE3 = ""
	bio1, err := biometric.Sign(hwPriv, "hw-key", capability.ScopeFSPut, "node-dual-cli", "node-dual-srv", manifest.FileSHA256, now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	badResp, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:      MethodTransferCommit,
		Scope:       capability.ScopeFSPut,
		Token:       tok,
		Biometric:   &bio1,
		Manifest:    &noB3Manifest,
		DestRelPath: "refused.bin",
	})
	if err != nil {
		t.Fatalf("rpc error on missing FileBLAKE3: %v", err)
	}
	if badResp.OK || !strings.Contains(badResp.Error, "BLAKE3") {
		t.Fatalf("expected wire-level BLAKE3 refusal, got %+v", badResp)
	}
	if _, statErr := os.Stat(filepath.Join(transferRoot, "refused.bin")); !os.IsNotExist(statErr) {
		t.Fatalf("refused transfer must not write destination file, statErr=%v", statErr)
	}

	// 2. Commit with valid dual SHA-256 + BLAKE3 succeeds over PQ-mTLS and writes exact bytes.
	bio2, err := biometric.Sign(hwPriv, "hw-key", capability.ScopeFSPut, "node-dual-cli", "node-dual-srv", manifest.FileSHA256, now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	okResp, err := cli.rpc(ctx, srv.Addr(), Request{
		Method:      MethodTransferCommit,
		Scope:       capability.ScopeFSPut,
		Token:       tok,
		Biometric:   &bio2,
		Manifest:    &manifest,
		DestRelPath: "accepted.bin",
	})
	if err != nil || !okResp.OK {
		t.Fatalf("expected valid dual-BLAKE3 commit to succeed, resp=%+v err=%v", okResp, err)
	}
	if okResp.FileSHA256 != manifest.FileSHA256 || okResp.FileBLAKE3 != blake3.Sum256Hex(payload) {
		t.Fatalf("unexpected commit digests: %+v", okResp)
	}
	gotBytes, err := os.ReadFile(filepath.Join(transferRoot, "accepted.bin"))
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("assembled payload mismatch: err=%v len=%d", err, len(gotBytes))
	}
}

func TestPQMTLSFleetPolicyEnforcement(t *testing.T) {
	now := time.Now().UTC()
	ca, err := cert.NewCA("augshell-policy-ca", func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "node-policy-srv", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	allowedRot, err := cert.NewAutoRotator(ca, "node-allowed-cli", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	rogueRot, err := cert.NewAutoRotator(ca, "node-unlisted-cli", 10*time.Minute, 2*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	sbDir := filepath.Join(tmp, "sb")
	if err := os.MkdirAll(sbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "note.txt"), []byte("hello-sandbox"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfs, err := sandbox.OpenConfinedFS(sbDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cfs.Close()

	store, err := transfer.OpenChunkStore(filepath.Join(tmp, "chunks"))
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(tmp, "audit.jsonl")
	aud, err := audit.Open(auditPath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	// Fleet policy allows node-allowed-cli ONLY exec.readonly (NOT fs.read, fs.put, or adb.logcat),
	// and does NOT list node-unlisted-cli at all.
	manifestPath := filepath.Join(tmp, "fleet-policy.json")
	manifestJSON := `{
  "version": 1,
  "peers": [
    {
      "name": "allowed-workstation",
      "node_id": "node-allowed-cli",
      "addr": "100.64.0.20:8443",
      "allowed_scopes": ["exec.readonly"]
    }
  ]
}`
	if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	policyReg, err := fleet.LoadManifestFile(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifestFile: %v", err)
	}

	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID:       "node-policy-srv",
		CA:           ca,
		Rotator:      srvRot,
		IssuerPub:    issuerPub,
		Audit:        aud,
		ChunkStore:   store,
		TransferRoot: filepath.Join(tmp, "dest"),
		FleetPolicy:  policyReg,
		SandboxFS:    cfs,
		ExecHandler: func(ctx context.Context, argv []string) (string, int, error) {
			return "OK_EXEC:" + strings.Join(argv, " "), 0, nil
		},
		NowFn: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	ctx := context.Background()
	allowedCli := &Client{CA: ca, Rotator: allowedRot, ExpectedServerID: "node-policy-srv"}
	rogueCli := &Client{CA: ca, Rotator: rogueRot, ExpectedServerID: "node-policy-srv"}

	// Mint broad token covering exec.readonly, fs.read, fs.put, adb.logcat for node-allowed-cli.
	broadTok, err := capability.Mint(
		issuerPriv, "op", "node-allowed-cli", "node-policy-srv",
		[]string{capability.ScopeExecReadonly, capability.ScopeFSRead, capability.ScopeFSPut, capability.ScopeADBLogcat},
		now, 10*time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Allowed peer + allowed scope (exec.readonly) -> ALLOW.
	execResp, err := allowedCli.Exec(ctx, srv.Addr(), broadTok, nil, capability.ScopeExecReadonly, []string{"uname", "-a"})
	if err != nil || !execResp.OK || !strings.Contains(execResp.Stdout, "OK_EXEC:uname -a") {
		t.Fatalf("allowed peer+scope failed: resp=%+v err=%v", execResp, err)
	}

	// 2. Allowed peer + valid token for fs.read (outside allowed_scopes ceiling) -> DENY.
	fsResp, err := allowedCli.FSRead(ctx, srv.Addr(), broadTok, "note.txt", 1024)
	if err != nil || fsResp.OK || !strings.Contains(fsResp.Error, "scope not permitted by peer fleet policy") {
		t.Fatalf("expected fleet policy ceiling DENY on fs.read, got resp=%+v err=%v", fsResp, err)
	}

	// 3. Allowed peer + valid token for fs.put -> DENY at transfer_plan.
	planResp, err := allowedCli.rpc(ctx, srv.Addr(), Request{
		Method:   MethodTransferPlan,
		Scope:    capability.ScopeFSPut,
		Token:    broadTok,
		Manifest: &transfer.Manifest{FileSHA256: strings.Repeat("a", 64)},
	})
	if err != nil || planResp.OK || !strings.Contains(planResp.Error, "scope not permitted by peer fleet policy") {
		t.Fatalf("expected fleet policy DENY on transfer_plan, got resp=%+v err=%v", planResp, err)
	}

	// 4. Allowed peer + valid token for adb.logcat -> DENY at adb_connect.
	if c, err := allowedCli.DialADB(ctx, srv.Addr(), broadTok, nil, capability.ScopeADBLogcat, "logcat", ""); err == nil {
		_ = c.Close()
		t.Fatalf("expected fleet policy DENY on adb_connect")
	} else if !strings.Contains(err.Error(), "scope not permitted by peer fleet policy") {
		t.Fatalf("unexpected adb_connect error: %v", err)
	}

	// 5. Unlisted peer with valid CA cert + valid signed token -> DENY fail-closed.
	rogueTok, err := capability.Mint(
		issuerPriv, "rogue", "node-unlisted-cli", "node-policy-srv",
		[]string{capability.ScopeExecReadonly}, now, 10*time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	rogueResp, err := rogueCli.Exec(ctx, srv.Addr(), rogueTok, nil, capability.ScopeExecReadonly, []string{"uname"})
	if err != nil || rogueResp.OK || !strings.Contains(rogueResp.Error, "peer not found in fleet registry") {
		t.Fatalf("expected fail-closed peer-not-found DENY for unlisted peer, got resp=%+v err=%v", rogueResp, err)
	}

	// 6. All 5 decisions (1 ALLOW + 4 DENY) verified in chained SHA-256 audit log.
	n, _, err := audit.VerifyChain(auditPath)
	if err != nil || n != 5 {
		t.Fatalf("expected 5 chained audit entries, got n=%d err=%v", n, err)
	}
}
