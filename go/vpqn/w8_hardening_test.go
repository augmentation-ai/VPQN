package vpqn

import (
	"crypto/tls"
	"crypto/x509"
	mrand "math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestW8_VPQN_W8_01_02_06_PQVerifyBearerTokenAndClockStep(t *testing.T) {
	// 1. VPQN-W8-01: ClientConfig.VerifyConnection must enforce PQRequire and HandshakeComplete.
	c, err := NewNodeCert("node-w8")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	cfg := ClientConfig(PQRequire, Fingerprint(leaf.Raw))
	badCS := tls.ConnectionState{
		Version:           tls.VersionTLS13,
		CurveID:           tls.X25519, // classical fallback must be rejected under PQRequire!
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{leaf},
	}
	if err := cfg.VerifyConnection(badCS); err == nil {
		t.Fatalf("ClientConfig(PQRequire).VerifyConnection accepted classical X25519")
	}
	tls12CS := badCS
	tls12CS.CurveID = tls.X25519MLKEM768
	tls12CS.Version = tls.VersionTLS12
	if err := cfg.VerifyConnection(tls12CS); err == nil {
		t.Fatalf("ClientConfig(PQRequire).VerifyConnection accepted TLS 1.2")
	}
	if _, err := NewNodeCert("bad\nname"); err == nil {
		t.Fatalf("NewNodeCert accepted control char in name")
	}

	// 2. VPQN-W8-02: Bearer auth must require exact "Bearer " prefix and non-empty token.
	for _, hdr := range []string{"", "tok-w8", "bearer tok-w8", "Basic tok-w8", "Bearer\ttok-w8", "Bearer "} {
		if isBearerAuthorized(hdr, "tok-w8") {
			t.Fatalf("isBearerAuthorized accepted invalid header %q", hdr)
		}
	}
	if isBearerAuthorized("Bearer ", "") {
		t.Fatalf("isBearerAuthorized accepted empty expected token")
	}
	if !isBearerAuthorized("Bearer "+"tok-w8", "tok-w8") {
		t.Fatalf("isBearerAuthorized rejected valid header")
	}
	// loadToken must reject hardlinks and empty files.
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "api.token")
	if err := os.WriteFile(tokPath, []byte("secret-w8-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hlPath := filepath.Join(dir, "api.hl")
	if err := os.Link(tokPath, hlPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadToken(hlPath); err == nil {
		t.Fatalf("loadToken accepted hardlinked token file")
	}
	_ = os.Remove(hlPath)
	emptyTok := filepath.Join(dir, "empty.token")
	_ = os.WriteFile(emptyTok, []byte("   \n"), 0o600)
	if _, err := loadToken(emptyTok); err == nil {
		t.Fatalf("loadToken accepted empty token file")
	}
	// savedControlFromState and neverJoined must refuse symlink tailscaled.state.
	tsDir := filepath.Join(dir, "tsnet")
	_ = os.MkdirAll(tsDir, 0o700)
	realSt := filepath.Join(dir, "real.state")
	_ = os.WriteFile(realSt, []byte(`{"_machinekey":"eA=="}`), 0o600)
	_ = os.Symlink(realSt, filepath.Join(tsDir, "tailscaled.state"))
	if _, err := savedControlFromState(dir); err == nil {
		t.Fatalf("savedControlFromState followed symlink tailscaled.state")
	}
	if neverJoined(dir) {
		t.Fatalf("neverJoined returned true for symlink tailscaled.state")
	}
	// ForgetState must refuse control chars.
	if err := ForgetState(filepath.Join(dir, "bad\nstate")); err == nil {
		t.Fatalf("ForgetState accepted newline in dir")
	}

	// 3. VPQN-W8-06: healPolicy must recover if wall clock jumps backward.
	p := &healPolicy{base: 10 * time.Second, max: time.Minute}
	t0 := time.Unix(1_765_000_100, 0)
	if p.observe(false, t0) {
		t.Fatalf("first bad sample should not heal")
	}
	if !p.observe(false, t0.Add(time.Second)) {
		t.Fatalf("second bad sample should heal")
	}
	// Wall clock jumps backward by 1 hour; next observe must NOT freeze forever.
	tBack := t0.Add(-time.Hour)
	if p.observe(false, tBack) {
		// wait resets relative to tBack; immediate tick won't fire, wait elapsed will.
		t.Fatalf("unexpected immediate heal on backward jump reset")
	}
	if !p.observe(false, tBack.Add(11*time.Second)) {
		t.Fatalf("healPolicy stayed frozen after backward clock jump")
	}
}

func TestW8_FuzzVPQNAuthPQAndHeal(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122281))
	badPrefixes := []string{"", "bearer ", "Basic ", "Token ", "Bearer\t", "Bearer  "}
	checks := 0
	for i := 0; i < 3000; i++ {
		switch i % 3 {
		case 0:
			hdr := badPrefixes[rng.Intn(len(badPrefixes))] + "secret-xyz"
			if isBearerAuthorized(hdr, "secret-xyz") {
				t.Fatalf("isBearerAuthorized accepted %q", hdr)
			}
		case 1:
			name := "bad" + string(rune(rng.Intn(32))) + "node"
			if _, err := NewNodeCert(name); err == nil {
				t.Fatalf("NewNodeCert accepted control char %q", name)
			}
		case 2:
			if strings.ContainsRune(string(rune(rng.Intn(32))), 0) {
				if err := ForgetState("/tmp/a\x00b"); err == nil {
					t.Fatalf("ForgetState accepted NUL")
				}
			} else {
				cs := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519, HandshakeComplete: true}
				if IsPQ(cs) {
					t.Fatalf("IsPQ accepted X25519")
				}
			}
		}
		checks++
	}
	t.Logf("VPQN_W8_CHECKS=%d", checks)
}
