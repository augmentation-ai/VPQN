// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/vault"
)

func secretFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestServeBootsFromLiveAugvaultdBroker(t *testing.T) {
	dir := t.TempDir()
	sb := filepath.Join(dir, "sb")
	if err := os.MkdirAll(sb, 0o700); err != nil {
		t.Fatal(err)
	}
	ca, err := cert.NewCA("augshelld-vault-boot-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	issuerPubKey, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	const bearer = "boot-test-vault-bearer-0123456789"
	vsrv, err := vault.StartLoopback("127.0.0.1:0", vault.ServerConfig{
		Grants: []vault.Grant{{Name: "boot-node", Token: bearer, CallerNodeID: "boot-node", Scopes: []string{capability.ScopeExecReadonly}}},
		CA:     ca, IssuerPriv: issuerPriv,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vsrv.Close()
	url := "http://" + vsrv.Addr()
	tok := secretFile(t, dir, "vault.token", bearer, 0o600)
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, ca.ExportCertPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	issuerHex := hex.EncodeToString(issuerPubKey)
	pins := []string{"--ca-cert", caFile, "--issuer-pub", issuerHex}

	stop := make(chan os.Signal, 1)
	stop <- syscall.SIGTERM
	var out, errb bytes.Buffer
	rc := runWithStop(append([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "boot-node", "--sandbox-root", sb,
		"--vault-url", url, "--vault-token-file", tok, "--adb-target", "127.0.0.1:9"}, pins...), &out, &errb, stop)
	if rc != 0 || !strings.Contains(out.String(), "AUGSHELLD_READY") || !strings.Contains(out.String(), "auth=augvaultd") || !strings.Contains(out.String(), "AUGSHELLD_STOPPED") {
		t.Fatalf("vault boot rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}

	// A pinned --ca-cert that cannot be read must refuse (the vault CA is never silently substituted).
	out.Reset()
	errb.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "boot-node", "--sandbox-root", sb,
		"--vault-url", url, "--vault-token-file", tok, "--issuer-pub", issuerHex, "--ca-cert", filepath.Join(dir, "missing.pem")}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "CA_READ_ERROR") {
		t.Fatalf("missing pinned CA must refuse rc=%d err=%q", rc, errb.String())
	}

	// Vault mode without independent pins refuses: trust is never adopted from the vault being authenticated to.
	for _, partial := range [][]string{nil, {"--ca-cert", caFile}, {"--issuer-pub", issuerHex}} {
		out.Reset()
		errb.Reset()
		if rc := run(append([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "boot-node", "--sandbox-root", sb,
			"--vault-url", url, "--vault-token-file", tok}, partial...), &out, &errb); rc != 2 || !strings.Contains(errb.String(), "independent trust pins") {
			t.Fatalf("vault mode with pins %v must refuse rc=%d err=%q", partial, rc, errb.String())
		}
	}

	// A pinned issuer key that differs from the vault's refuses (swapped or rotated vault key).
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	out.Reset()
	errb.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "boot-node", "--sandbox-root", sb,
		"--vault-url", url, "--vault-token-file", tok, "--ca-cert", caFile, "--issuer-pub", hex.EncodeToString(otherPub)}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "VAULT_TRUST_ERROR") {
		t.Fatalf("issuer pin mismatch must refuse rc=%d err=%q", rc, errb.String())
	}

	// Wrong bearer token fails closed.
	badTok := secretFile(t, dir, "bad.token", "wrong-bearer-token-9999999999", 0o600)
	out.Reset()
	errb.Reset()
	if rc := run(append([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "boot-node", "--sandbox-root", sb,
		"--vault-url", url, "--vault-token-file", badTok}, pins...), &out, &errb); rc == 0 || !strings.Contains(errb.String(), "VAULT_TRUST_ERROR") {
		t.Fatalf("wrong vault token must refuse rc=%d err=%q", rc, errb.String())
	}

	// Token file with 0644 or 0700 is refused.
	for _, mode := range []os.FileMode{0o644, 0o700} {
		p := secretFile(t, dir, "mode-"+mode.String()+".token", bearer, mode)
		out.Reset()
		errb.Reset()
		if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "boot-node", "--sandbox-root", sb,
			"--vault-url", url, "--vault-token-file", p}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "VAULT_REFUSED") {
			t.Fatalf("mode %v token file must be refused rc=%d err=%q", mode, rc, errb.String())
		}
	}

	// --self-test-ca cannot be combined with vault flags.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "boot-node", "--sandbox-root", sb,
		"--vault-url", url, "--vault-token-file", tok, "--self-test-ca"}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "cannot be combined") {
		t.Fatalf("self-test-ca + vault must refuse rc=%d err=%q", rc, errb.String())
	}

	// No credentials and no --self-test-ca refuses.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "boot-node", "--sandbox-root", sb}, &out, &errb); rc == 0 {
		t.Fatalf("serve without credentials must refuse")
	}

	// The opaque ADB stream is a lab switch and needs a target.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "boot-node", "--sandbox-root", sb, "--self-test-ca", "--adb-lab-opaque-stream"}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "--adb-lab-opaque-stream needs --adb-target") {
		t.Fatalf("opaque stream without a target must be refused rc=%d err=%q", rc, errb.String())
	}

	// ADB target must be loopback and never :22/:5555.
	for _, bad := range []string{"100.64.0.1:9", "127.0.0.1:22", "127.0.0.1:5555", "not-an-addr"} {
		out.Reset()
		errb.Reset()
		if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "boot-node", "--sandbox-root", sb, "--self-test-ca", "--adb-target", bad}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "ADB_TARGET_REFUSED") {
			t.Fatalf("adb-target %q must be refused rc=%d err=%q", bad, rc, errb.String())
		}
	}
}

func TestServeStaticCAFilesMode(t *testing.T) {
	dir := t.TempDir()
	sb := filepath.Join(dir, "sb")
	if err := os.MkdirAll(sb, 0o700); err != nil {
		t.Fatal(err)
	}
	ca, err := cert.NewCA("augshelld-static-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert, _, err := ca.Mint("static-node", 10*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := ca.ExportCertPEM()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsCert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(tlsCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "leaf.pem")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	issuerPub, _, _ := ed25519.GenerateKey(rand.Reader)
	issuerHex := hex.EncodeToString(issuerPub)

	keyPath := filepath.Join(dir, "leaf.key")
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan os.Signal, 1)
	stop <- syscall.SIGTERM
	var out, errb bytes.Buffer
	rc := runWithStop([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "static-node", "--sandbox-root", sb,
		"--ca-cert", caPath, "--cert", certPath, "--key", keyPath, "--issuer-pub", issuerHex}, &out, &errb, stop)
	if rc != 0 || !strings.Contains(out.String(), "auth=ca-file") {
		t.Fatalf("static CA boot rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}

	// Key with exec bit / group-readable mode refused.
	for _, mode := range []os.FileMode{0o700, 0o640, 0o644} {
		p := filepath.Join(dir, "leaf-"+mode.String()+".key")
		if err := os.WriteFile(p, keyPEM, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errb.Reset()
		if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "static-node", "--sandbox-root", sb,
			"--ca-cert", caPath, "--cert", certPath, "--key", p, "--issuer-pub", issuerHex}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "KEY_PERM_REFUSED") {
			t.Fatalf("key mode %v must be refused rc=%d err=%q", mode, rc, errb.String())
		}
	}

	// Leaf signed by a different CA or wrong node id is refused.
	otherCA, _ := cert.NewCA("other-ca", nil)
	otherCert, _, _ := otherCA.Mint("static-node", 10*time.Minute, nil)
	otherCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherCert.Certificate[0]})
	otherCertPath := filepath.Join(dir, "other.pem")
	if err := os.WriteFile(otherCertPath, otherCertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "static-node", "--sandbox-root", sb,
		"--ca-cert", caPath, "--cert", otherCertPath, "--key", keyPath, "--issuer-pub", issuerHex}, &out, &errb); rc == 0 {
		t.Fatalf("leaf from untrusted CA must be refused")
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "wrong-node", "--sandbox-root", sb,
		"--ca-cert", caPath, "--cert", certPath, "--key", keyPath, "--issuer-pub", issuerHex}, &out, &errb); rc == 0 {
		t.Fatalf("leaf for a different node id must be refused")
	}

	// Missing --issuer-pub refused.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"serve", "--listen", "127.0.0.1:0", "--node-id", "static-node", "--sandbox-root", sb,
		"--ca-cert", caPath, "--cert", certPath, "--key", keyPath}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "requires --ca-cert, --cert, --key, and --issuer-pub") {
		t.Fatalf("static mode without issuer-pub must refuse rc=%d err=%q", rc, errb.String())
	}
}
