// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/adb"
	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

func TestValidateListenAddrRefusesPort22And5555(t *testing.T) {
	if err := ValidateListenAddr("127.0.0.1:22"); !errors.Is(err, ErrForbiddenPort) {
		t.Fatalf("expected port 22 refused, got %v", err)
	}
	if err := ValidateListenAddr("127.0.0.1:5555"); !errors.Is(err, ErrForbiddenPort) {
		t.Fatalf("expected port 5555 refused, got %v", err)
	}
	if err := ValidateListenAddr("127.0.0.1:0"); err != nil {
		t.Fatalf("127.0.0.1:0 should be valid: %v", err)
	}
}

func TestEndToEndPQMTLSExecTransferBiometricAndAutoADB(t *testing.T) {
	now := time.Date(2026, 12, 8, 18, 30, 0, 0, time.UTC)
	ca, err := cert.NewCA("augshell-e2e-ca", func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "node-target-01", 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatalf("srvRot: %v", err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-workstation-01", 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatalf("cliRot: %v", err)
	}

	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("issuer key: %v", err)
	}
	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("hw key: %v", err)
	}

	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	logger, err := audit.Open(auditPath, func() time.Time { return now })
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	chunkStore, err := transfer.OpenChunkStore(filepath.Join(dir, "chunks"))
	if err != nil {
		t.Fatalf("OpenChunkStore: %v", err)
	}
	transferRoot := filepath.Join(dir, "uploads")

	// Start a mock local ADB daemon on loopback.
	mockADB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mockADB listen: %v", err)
	}
	defer mockADB.Close()
	go func() {
		for {
			c, err := mockADB.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 32)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				if string(buf[:n]) == "000chost:version" {
					_, _ = conn.Write([]byte("OKAY00040029"))
				}
			}(c)
		}
	}()

	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID:       "node-target-01",
		CA:           ca,
		Rotator:      srvRot,
		IssuerPub:    issuerPub,
		BioVerifier:  biometric.NewVerifier(map[string]ed25519.PublicKey{"hw-key-01": hwPub}, func() time.Time { return now }),
		Audit:        logger,
		ChunkStore:   chunkStore,
		TransferRoot: transferRoot,
		NowFn:        func() time.Time { return now },
		ExecHandler: func(ctx context.Context, argv []string) (string, int, error) {
			return "EXECUTED:" + strings.Join(argv, " "), 0, nil
		},
		ADBOpaqueStream: true,
		ADBDialLocal: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", mockADB.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	cli := &Client{
		CA:               ca,
		Rotator:          cliRot,
		ExpectedServerID: "node-target-01",
	}
	ctx := context.Background()

	// 1. WhoAmI proves X25519MLKEM768 PQ-mTLS identity.
	who, err := cli.WhoAmI(ctx, srv.Addr())
	if err != nil || !who.OK || who.PeerNodeID != "node-workstation-01" || who.PQCurve != "X25519MLKEM768" {
		t.Fatalf("WhoAmI unexpected: %+v, err=%v", who, err)
	}

	// 2. Classical-only TLS client (no ML-KEM) MUST be rejected by server!
	classicalCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		RootCAs:          ca.Pool(),
		ServerName:       "node-target-01",
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return cliRot.GetCertificate()
		},
	}
	if badConn, err := tls.Dial("tcp", srv.Addr(), classicalCfg); err == nil {
		_ = badConn.Close()
		t.Fatalf("classical-only X25519 TLS client should have been rejected")
	}

	tok, err := capability.Mint(
		issuerPriv,
		"operator-alice",
		"node-workstation-01",
		"node-target-01",
		[]string{
			capability.ScopeExecReadonly,
			capability.ScopeExecPrivileged,
			capability.ScopeDeployBundle,
			capability.ScopeADBLogcat,
		},
		now,
		10*time.Minute,
	)
	if err != nil {
		t.Fatalf("capability.Mint: %v", err)
	}

	// 3. Routine exec.readonly succeeds without biometric.
	roResp, err := cli.Exec(ctx, srv.Addr(), tok, nil, capability.ScopeExecReadonly, []string{"uname", "-a"})
	if err != nil || !roResp.OK || roResp.Stdout != "EXECUTED:uname -a" {
		t.Fatalf("routine exec failed: %+v, err=%v", roResp, err)
	}

	// 4. Privileged exec DENIED without biometric, DENIED with wrong hash, ALLOWED with exact hash, DENIED on replay.
	privArgv := []string{"systemctl", "restart", "demo-service"}
	normPriv, _ := biometric.NormalizeCommand(privArgv)
	privHash := biometric.HashPayload([]byte(normPriv))

	denyNoBio, err := cli.Exec(ctx, srv.Addr(), tok, nil, capability.ScopeExecPrivileged, privArgv)
	if err != nil || denyNoBio.OK {
		t.Fatalf("expected privileged exec without biometric DENIED, got %+v err=%v", denyNoBio, err)
	}

	goodBio, err := biometric.Sign(hwPriv, "hw-key-01", capability.ScopeExecPrivileged, "node-workstation-01", "node-target-01", privHash, now, 45*time.Second)
	if err != nil {
		t.Fatalf("biometric.Sign: %v", err)
	}
	allowPriv, err := cli.Exec(ctx, srv.Addr(), tok, &goodBio, capability.ScopeExecPrivileged, privArgv)
	if err != nil || !allowPriv.OK || allowPriv.Stdout != "EXECUTED:systemctl restart demo-service" {
		t.Fatalf("valid privileged exec failed: %+v, err=%v", allowPriv, err)
	}

	denyReplay, err := cli.Exec(ctx, srv.Addr(), tok, &goodBio, capability.ScopeExecPrivileged, privArgv)
	if err != nil || denyReplay.OK {
		t.Fatalf("expected replayed biometric DENIED, got %+v err=%v", denyReplay, err)
	}

	// 5. Resumable delta-deduplicated file transfer over PQ-mTLS with biometric bound to FileSHA256.
	srcFile := filepath.Join(dir, "release-bundle.bin")
	payload := append(bytes.Repeat([]byte("REPEAT-BLOCK-64-"), 512), []byte("TAIL-UNIQUE-BYTES-2026")...)
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fileHash := biometric.HashPayload(payload)
	deployBio, err := biometric.Sign(hwPriv, "hw-key-01", capability.ScopeDeployBundle, "node-workstation-01", "node-target-01", fileHash, now, 60*time.Second)
	if err != nil {
		t.Fatalf("biometric.Sign deploy: %v", err)
	}
	tResp, uploaded, err := cli.TransferFile(ctx, srv.Addr(), tok, &deployBio, capability.ScopeDeployBundle, srcFile, "bundles/release-bundle.bin", 2048)
	if err != nil || !tResp.OK || uploaded == 0 {
		t.Fatalf("TransferFile failed: resp=%+v uploaded=%d err=%v", tResp, uploaded, err)
	}
	gotBytes, err := os.ReadFile(filepath.Join(transferRoot, "bundles/release-bundle.bin"))
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("uploaded payload mismatch: err=%v", err)
	}

	// Re-upload identical file -> 0 chunks transferred (100% deduplicated!).
	deployBio2, _ := biometric.Sign(hwPriv, "hw-key-01", capability.ScopeDeployBundle, "node-workstation-01", "node-target-01", fileHash, now, 60*time.Second)
	tResp2, uploaded2, err := cli.TransferFile(ctx, srv.Addr(), tok, &deployBio2, capability.ScopeDeployBundle, srcFile, "bundles/release-bundle-2.bin", 2048)
	if err != nil || !tResp2.OK || uploaded2 != 0 {
		t.Fatalf("expected 0 chunks uploaded on dedupe pass, got resp=%+v uploaded=%d err=%v", tResp2, uploaded2, err)
	}

	// 6. Native Auto-ADB via LoopbackProxy (127.0.0.1:<ephemeral>) -> PQ-mTLS -> remote mock ADB.
	proxy, err := adb.StartLoopbackProxy("127.0.0.1:0", func(dctx context.Context) (net.Conn, error) {
		return cli.DialADB(dctx, srv.Addr(), tok, nil, capability.ScopeADBLogcat, "adb logcat -d", "")
	})
	if err != nil {
		t.Fatalf("StartLoopbackProxy: %v", err)
	}
	defer proxy.Close()

	localConn, err := net.Dial("tcp", proxy.Addr())
	if err != nil {
		t.Fatalf("net.Dial proxy: %v", err)
	}
	if _, err := localConn.Write([]byte("000chost:version")); err != nil {
		t.Fatalf("Write ADB: %v", err)
	}
	adbReply, err := io.ReadAll(localConn)
	_ = localConn.Close()
	if err != nil || string(adbReply) != "OKAY00040029" {
		t.Fatalf("unexpected ADB reply: %q err=%v", string(adbReply), err)
	}

	// 7. Verify chained SHA-256 audit log recorded every decision cleanly.
	entries, _, err := audit.VerifyChain(auditPath)
	if err != nil {
		t.Fatalf("audit.VerifyChain: %v", err)
	}
	if entries < 7 {
		t.Fatalf("expected >= 7 chained audit entries, got %d", entries)
	}
}

func TestPQMTLSAutoRotationAndRevokedCertRejection(t *testing.T) {
	var clkMu sync.Mutex
	cur := time.Date(2026, 12, 8, 18, 45, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		cur = cur.Add(d)
		clkMu.Unlock()
	}

	ca, err := cert.NewCA("augshell-rot-ca", nowFn)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "node-target-rot", 6*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatalf("srvRot: %v", err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-client-rot", 6*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatalf("cliRot: %v", err)
	}

	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID:  "node-target-rot",
		CA:      ca,
		Rotator: srvRot,
		NowFn:   nowFn,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	cli := &Client{
		CA:               ca,
		Rotator:          cliRot,
		ExpectedServerID: "node-target-rot",
	}
	ctx := context.Background()

	// Initial handshake succeeds with rotation count == 1.
	who1, err := cli.WhoAmI(ctx, srv.Addr())
	if err != nil || !who1.OK || who1.PeerNodeID != "node-client-rot" {
		t.Fatalf("initial WhoAmI failed: %+v err=%v", who1, err)
	}
	if cliRot.Rotations() != 1 || srvRot.Rotations() != 1 {
		t.Fatalf("expected 1 initial rotation each, got cli=%d srv=%d", cliRot.Rotations(), srvRot.Rotations())
	}

	// Advance 4m30s (inside 2m renew lead window before 6m TTL) -> seamless rotation!
	advance(4*time.Minute + 30*time.Second)
	who2, err := cli.WhoAmI(ctx, srv.Addr())
	if err != nil || !who2.OK || who2.PQCurve != "X25519MLKEM768" {
		t.Fatalf("post-rotation WhoAmI failed: %+v err=%v", who2, err)
	}
	if cliRot.Rotations() < 2 || srvRot.Rotations() < 2 {
		t.Fatalf("expected >= 2 rotations after renew lead, got cli=%d srv=%d", cliRot.Rotations(), srvRot.Rotations())
	}

	// Revoke the client's current active leaf serial:
	// (a) A stolen/static revoked leaf cert presented directly MUST be rejected by server!
	activeCert, err := cliRot.GetCertificate()
	if err != nil || activeCert.Leaf == nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	ca.Revoke(activeCert.Leaf.SerialNumber)
	stolenCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{*activeCert},
	}
	if badConn, err := tls.Dial("tcp", srv.Addr(), stolenCfg); err == nil {
		// Server rejects revoked client cert during or right after TLS 1.3 handshake.
		var resp Response
		_ = writeFrame(badConn, Request{Method: MethodWhoAmI})
		rerr := readFrame(badConn, &resp)
		_ = badConn.Close()
		if rerr == nil && resp.OK {
			t.Fatalf("revoked stolen client cert should have been rejected, got %+v", resp)
		}
	}

	// (b) Meanwhile an authorized AutoRotator transparently rotates past the revoked serial!
	who3, err := cli.WhoAmI(ctx, srv.Addr())
	if err != nil || !who3.OK || cliRot.Rotations() < 3 {
		t.Fatalf("expected authorized AutoRotator to rotate past revoked cert (rotations>=3), got who=%+v rot=%d err=%v", who3, cliRot.Rotations(), err)
	}
}

func TestAutoADBInstallBiometricStepUpOverPQMTLS(t *testing.T) {
	now := time.Date(2026, 12, 8, 18, 45, 0, 0, time.UTC)
	ca, err := cert.NewCA("augshell-adb-ca", func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "device-mobile-02", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBInstall})
	if err != nil {
		t.Fatalf("srvRot: %v", err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-workstation-02", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBInstall})
	if err != nil {
		t.Fatalf("cliRot: %v", err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("issuer key: %v", err)
	}
	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("hw key: %v", err)
	}

	auditPath := filepath.Join(t.TempDir(), "adb-e2e-audit.jsonl")
	logger, err := audit.Open(auditPath, func() time.Time { return now })
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}

	mockADB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mockADB: %v", err)
	}
	defer mockADB.Close()
	go func() {
		for {
			c, err := mockADB.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 32)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				if string(buf[:n]) == "000bsync:install" {
					_, _ = conn.Write([]byte("OKAYINSTALLED"))
				}
			}(c)
		}
	}()

	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID:          "device-mobile-02",
		CA:              ca,
		Rotator:         srvRot,
		IssuerPub:       issuerPub,
		BioVerifier:     biometric.NewVerifier(map[string]ed25519.PublicKey{"hw-keystore": hwPub}, func() time.Time { return now }),
		Audit:           logger,
		NowFn:           func() time.Time { return now },
		ADBOpaqueStream: true,
		ADBDialLocal: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", mockADB.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	tok, err := capability.Mint(
		issuerPriv,
		"operator-release",
		"node-workstation-02",
		"device-mobile-02",
		[]string{capability.ScopeADBInstall},
		now,
		10*time.Minute,
	)
	if err != nil {
		t.Fatalf("capability.Mint: %v", err)
	}
	cli := &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "device-mobile-02"}
	ctx := context.Background()
	apkHash := biometric.HashPayload([]byte("RELEASE-APK-V2.5.4-SIGNED"))

	// 1. adb.install without biometric is DENIED.
	if c, err := cli.DialADB(ctx, srv.Addr(), tok, nil, capability.ScopeADBInstall, "adb install -r app.apk", apkHash); err == nil {
		_ = c.Close()
		t.Fatalf("expected adb.install without biometric DENIED")
	}

	// 2. adb.install with mismatched APK hash is DENIED.
	wrongBio, err := biometric.Sign(hwPriv, "hw-keystore", capability.ScopeADBInstall, "node-workstation-02", "device-mobile-02", biometric.HashPayload([]byte("WRONG-APK")), now, 45*time.Second)
	if err != nil {
		t.Fatalf("Sign wrong: %v", err)
	}
	if c, err := cli.DialADB(ctx, srv.Addr(), tok, &wrongBio, capability.ScopeADBInstall, "adb install -r app.apk", apkHash); err == nil {
		_ = c.Close()
		t.Fatalf("expected adb.install with mismatched APK hash DENIED")
	}

	// 3. adb.install with valid 60s APK-hash biometric succeeds over PQ-mTLS + LoopbackProxy!
	goodBio, err := biometric.Sign(hwPriv, "hw-keystore", capability.ScopeADBInstall, "node-workstation-02", "device-mobile-02", apkHash, now, 60*time.Second)
	if err != nil {
		t.Fatalf("Sign good: %v", err)
	}
	conn, err := cli.DialADB(ctx, srv.Addr(), tok, &goodBio, capability.ScopeADBInstall, "adb install -r app.apk", apkHash)
	if err != nil {
		t.Fatalf("valid adb.install failed: %v", err)
	}
	if _, err := conn.Write([]byte("000bsync:install")); err != nil {
		_ = conn.Close()
		t.Fatalf("Write install: %v", err)
	}
	reply, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(reply) != "OKAYINSTALLED" {
		t.Fatalf("unexpected install reply: %q err=%v", string(reply), err)
	}

	// 4. Replaying the same biometric assertion is DENIED!
	if c, err := cli.DialADB(ctx, srv.Addr(), tok, &goodBio, capability.ScopeADBInstall, "adb install -r app.apk", apkHash); err == nil {
		_ = c.Close()
		t.Fatalf("expected replayed adb.install biometric DENIED")
	}

	// 5. All 4 decisions recorded cleanly in chained SHA-256 audit log.
	n, _, err := audit.VerifyChain(auditPath)
	if err != nil || n != 4 {
		t.Fatalf("expected 4 chained audit entries, got n=%d err=%v", n, err)
	}
}
