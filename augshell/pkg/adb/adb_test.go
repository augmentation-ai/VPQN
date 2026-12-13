// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package adb

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/pq"
)

func TestLoopbackBindAndRegistryRejectUnsafeTargets(t *testing.T) {
	badBinds := []string{
		"0.0.0.0:0",
		":::0",
		"192.0.2.50:0",
		"100.64.0.10:0",
		"127.0.0.1:5555",
		"127.0.0.1:22",
	}
	for _, addr := range badBinds {
		if err := ValidateLoopbackBind(addr); err == nil {
			t.Fatalf("expected bind %q to be refused", addr)
		}
	}
	if err := ValidateLoopbackBind("127.0.0.1:0"); err != nil {
		t.Fatalf("127.0.0.1:0 must be allowed: %v", err)
	}

	reg := NewDeviceRegistry()
	if err := reg.Register("mobile", "device-mobile", "100.64.0.21:5555"); !errors.Is(err, ErrForbiddenPort) {
		t.Fatalf("expected Wi-Fi ADB :5555 refused, got %v", err)
	}
	if err := reg.Register("mobile", "device-mobile", "100.64.0.21:22"); !errors.Is(err, ErrForbiddenPort) {
		t.Fatalf("expected port 22 refused, got %v", err)
	}
	if err := reg.Register("mobile", "device-mobile", "100.64.0.21:8443"); err != nil {
		t.Fatalf("valid VPQN registration failed: %v", err)
	}
	got, err := reg.Resolve("mobile")
	if err != nil || got.NodeID != "device-mobile" {
		t.Fatalf("Resolve mobile mismatch: %+v, %v", got, err)
	}
}

func TestAutoADBPolicyGateBiometricAndAuditChain(t *testing.T) {
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey issuer: %v", err)
	}
	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey hw: %v", err)
	}

	auditPath := filepath.Join(t.TempDir(), "adb-audit.jsonl")
	logger, err := audit.Open(auditPath, func() time.Time { return now })
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	gate := &PolicyGate{
		IssuerPub:   issuerPub,
		BioVerifier: biometric.NewVerifier(map[string]ed25519.PublicKey{"hw-keystore": hwPub}, func() time.Time { return now }),
		Audit:       logger,
		NowFn:       func() time.Time { return now },
	}

	tok, err := capability.Mint(
		issuerPriv,
		"agent-qa",
		"node-workstation",
		"device-mobile",
		[]string{capability.ScopeADBLogcat, capability.ScopeADBInstall},
		now,
		10*time.Minute,
	)
	if err != nil {
		t.Fatalf("capability.Mint: %v", err)
	}

	// 1. Routine adb.logcat succeeds without biometric.
	if err := gate.Authorize(PolicyRequest{
		Token:        tok,
		CallerNodeID: "node-workstation",
		TargetNodeID: "device-mobile",
		Scope:        capability.ScopeADBLogcat,
		Action:       "adb logcat -d -t 50",
	}); err != nil {
		t.Fatalf("routine adb.logcat denied: %v", err)
	}

	apkBytes := []byte("APK-RELEASE-V2.5.3-BINARY-PAYLOAD")
	apkHash := biometric.HashPayload(apkBytes)

	// 2. adb.install without biometric is DENIED.
	if err := gate.Authorize(PolicyRequest{
		Token:        tok,
		CallerNodeID: "node-workstation",
		TargetNodeID: "device-mobile",
		Scope:        capability.ScopeADBInstall,
		Action:       "adb install -r app.apk",
		TargetSHA256: apkHash,
	}); !errors.Is(err, ErrBiometricRequired) {
		t.Fatalf("expected ErrBiometricRequired, got %v", err)
	}

	// 3. adb.install with mismatched APK hash is DENIED.
	wrongBio, err := biometric.Sign(hwPriv, "hw-keystore", capability.ScopeADBInstall, "node-workstation", "device-mobile", biometric.HashPayload([]byte("OTHER-APK")), now, 45*time.Second)
	if err != nil {
		t.Fatalf("biometric.Sign: %v", err)
	}
	if err := gate.Authorize(PolicyRequest{
		Token:        tok,
		CallerNodeID: "node-workstation",
		TargetNodeID: "device-mobile",
		Scope:        capability.ScopeADBInstall,
		Action:       "adb install -r app.apk",
		TargetSHA256: apkHash,
		Biometric:    &wrongBio,
	}); !errors.Is(err, biometric.ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch, got %v", err)
	}

	// 4. adb.install with exact APK-hash 60s biometric is ALLOWED.
	goodBio, err := biometric.Sign(hwPriv, "hw-keystore", capability.ScopeADBInstall, "node-workstation", "device-mobile", apkHash, now, 60*time.Second)
	if err != nil {
		t.Fatalf("biometric.Sign good: %v", err)
	}
	if err := gate.Authorize(PolicyRequest{
		Token:        tok,
		CallerNodeID: "node-workstation",
		TargetNodeID: "device-mobile",
		Scope:        capability.ScopeADBInstall,
		Action:       "adb install -r app.apk",
		TargetSHA256: apkHash,
		Biometric:    &goodBio,
	}); err != nil {
		t.Fatalf("valid adb.install denied: %v", err)
	}

	// 5. Replaying the same biometric assertion is DENIED.
	if err := gate.Authorize(PolicyRequest{
		Token:        tok,
		CallerNodeID: "node-workstation",
		TargetNodeID: "device-mobile",
		Scope:        capability.ScopeADBInstall,
		Action:       "adb install -r app.apk",
		TargetSHA256: apkHash,
		Biometric:    &goodBio,
	}); !errors.Is(err, biometric.ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Verify immutable SHA-256 audit chain recorded all 5 decisions.
	n, _, err := audit.VerifyChain(auditPath)
	if err != nil {
		t.Fatalf("audit.VerifyChain: %v", err)
	}
	if n != 5 {
		t.Fatalf("expected 5 audit entries, got %d", n)
	}
}

func TestLoopbackProxyOverPQMTLS(t *testing.T) {
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	ca, err := cert.NewCA("augshell-test-ca", func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "device-mobile", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBLogcat})
	if err != nil {
		t.Fatalf("srvRot: %v", err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-workstation", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBLogcat})
	if err != nil {
		t.Fatalf("cliRot: %v", err)
	}

	// Mock remote PQ-mTLS ADB bridge speaking ADB protocol frame ("000chost:version" -> "OKAY00040029").
	srvLn, err := tls.Listen("tcp", "127.0.0.1:0", pq.ServerTLSConfig(ca, srvRot))
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer srvLn.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, err := srvLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tc := conn.(*tls.Conn)
		if err := tc.Handshake(); err != nil {
			return
		}
		if _, err := pq.VerifyConnectionPQ(tc.ConnectionState(), ca, "node-workstation"); err != nil {
			return
		}
		buf := make([]byte, 16)
		n, err := tc.Read(buf)
		if err != nil || string(buf[:n]) != "000chost:version" {
			return
		}
		_, _ = tc.Write([]byte("OKAY00040029"))
	}()

	cliTLS := pq.ClientTLSConfig(ca, cliRot, "device-mobile")
	proxy, err := StartLoopbackProxy("127.0.0.1:0", func(ctx context.Context) (net.Conn, error) {
		d := &tls.Dialer{Config: cliTLS}
		return d.DialContext(ctx, "tcp", srvLn.Addr().String())
	})
	if err != nil {
		t.Fatalf("StartLoopbackProxy: %v", err)
	}
	defer proxy.Close()

	// Verify local client talks plain ADB to 127.0.0.1:<ephemeral> while wire is PQ-mTLS.
	localConn, err := net.Dial("tcp", proxy.Addr())
	if err != nil {
		t.Fatalf("net.Dial proxy: %v", err)
	}
	if _, err := localConn.Write([]byte("000chost:version")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	resp, err := io.ReadAll(localConn)
	_ = localConn.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(resp) != "OKAY00040029" {
		t.Fatalf("unexpected ADB bridge response: %q", string(resp))
	}
	<-srvDone
	if proxy.ConnectionsTotal() != 1 {
		t.Fatalf("expected 1 proxied connection, got %d", proxy.ConnectionsTotal())
	}
}

func TestValidateLoopbackBindIsExactly127001Or1(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:0": true, "[::1]:0": true, "127.0.0.2:0": false, "[::ffff:127.0.0.1]:0": false, "localhost:0": false} {
		if got := ValidateLoopbackBind(addr) == nil; got != want {
			t.Errorf("ValidateLoopbackBind(%q) accepted=%v, want %v", addr, got, want)
		}
	}
}
