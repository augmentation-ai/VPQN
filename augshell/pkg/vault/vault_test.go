// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestVaultUnixBrokerMintBiometricAndAudit(t *testing.T) {
	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)
	ca, err := cert.NewCA("augshell-vault-test-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	bioPub, bioPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	allow := true
	sockDir, err := os.MkdirTemp("", "avd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "augvaultd.sock")
	srv, err := StartUnix(sockPath, ServerConfig{
		Grants: []Grant{{
			Name: "client-test", Token: "test-vault-bearer-token-0123456789", CallerNodeID: "node-client-01",
			Principals: []string{"agent:operator-01"}, TargetNodeIDs: []string{"node-server-01"},
			Scopes: []string{capability.ScopeExecReadonly, capability.ScopeDeployBundle},
		}},
		CA:       ca,
		BioKeyID: "hw-keystore-01",
		BioPriv:  bioPriv,
		NowFn:    func() time.Time { return now },
		Approver: func(_ context.Context, req BiometricApproveRequest) (bool, error) {
			return allow && req.TargetNodeID == "node-server-01", nil
		},
	})
	if err != nil {
		t.Fatalf("StartUnix: %v", err)
	}
	defer srv.Close()

	// Verify 0600 socket permissions.
	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket perms=%o want 0600", fi.Mode().Perm())
	}

	// Refuse symlink socket path.
	symSock := filepath.Join(t.TempDir(), "sym.sock")
	if err := os.Symlink(sockPath, symSock); err != nil {
		t.Fatal(err)
	}
	if _, err := NewUnixClient(symSock, "test-vault-bearer-token-0123456789"); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("symlink socket expected ErrSymlinkRefused, got %v", err)
	}

	// Refuse non-loopback HTTP clients.
	for _, badURL := range []string{fmt.Sprintf("http://%d.%d.%d.%d:80", 169, 254, 169, 254), "http://0.0.0.0:8080", "https://example.com"} {
		if _, err := NewLoopbackClient(badURL, "test-vault-bearer-token-0123456789"); !errors.Is(err, ErrNonLoopback) {
			t.Fatalf("NewLoopbackClient(%q) expected ErrNonLoopback, got %v", badURL, err)
		}
	}

	// Wrong bearer token fails closed: the broker cannot prove knowledge of it, so nothing is sent (ErrServerAuth).
	badClient, err := NewUnixClient(sockPath, "wrong-bearer-token-9999999999")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := badClient.MintTLSCert(context.Background(), "node-client-01", 10*time.Minute, []string{capability.ScopeExecReadonly}); !errors.Is(err, ErrServerAuth) {
		t.Fatalf("expected ErrServerAuth, got %v", err)
	}

	client, err := NewUnixClient(sockPath, "test-vault-bearer-token-0123456789")
	if err != nil {
		t.Fatal(err)
	}

	// Mint valid 10m ephemeral cert and verify with CA.
	_, leaf, err := client.MintTLSCert(context.Background(), "node-client-01", 10*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatalf("MintTLSCert: %v", err)
	}
	gotNode, err := ca.VerifyLeaf(leaf, "node-client-01")
	if err != nil || gotNode != "node-client-01" {
		t.Fatalf("VerifyLeaf got=%q err=%v", gotNode, err)
	}

	// Request biometric step-up approval and verify signature + exact command hash.
	norm, err := biometric.NormalizeCommand([]string{"deploy-bundle", "release-01"})
	if err != nil {
		t.Fatal(err)
	}
	cmdHash := biometric.HashPayload([]byte(norm))
	assertion, err := client.RequestBiometricStepUp(context.Background(), BiometricApproveRequest{
		Scope:        capability.ScopeDeployBundle,
		CallerNodeID: "node-client-01",
		TargetNodeID: "node-server-01",
		TargetSHA256: cmdHash,
		TTLSeconds:   45,
		Reason:       "prod deploy bundle",
	})
	if err != nil {
		t.Fatalf("RequestBiometricStepUp: %v", err)
	}
	bv := biometric.NewVerifier(map[string]ed25519.PublicKey{"hw-keystore-01": bioPub}, func() time.Time { return now.Add(5 * time.Second) })
	if err := bv.Verify(assertion, capability.ScopeDeployBundle, "node-client-01", "node-server-01", cmdHash); err != nil {
		t.Fatalf("biometric verify failed: %v", err)
	}

	// Denied biometric prompt fails closed.
	allow = false
	if _, err := client.RequestBiometricStepUp(context.Background(), BiometricApproveRequest{
		Scope:        capability.ScopeDeployBundle,
		CallerNodeID: "node-client-01",
		TargetNodeID: "node-server-01",
		TargetSHA256: cmdHash,
		TTLSeconds:   45,
	}); !errors.Is(err, ErrBiometricDenied) {
		t.Fatalf("expected ErrBiometricDenied, got %v", err)
	}

	// Forward an immutable audit entry.
	aud, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	entry, err := aud.Append(audit.Entry{
		CallerNodeID: "node-client-01",
		TargetNodeID: "node-server-01",
		Principal:    "agent:operator-01",
		Scope:        capability.ScopeDeployBundle,
		Action:       "deploy-bundle release-01",
		TargetSHA256: cmdHash,
		BiometricID:  "hw-keystore-01",
		Decision:     "ALLOW",
		Reason:       "ok",
	})
	if err != nil {
		t.Fatal(err)
	}
	ack, err := client.PushAuditReceipt(context.Background(), entry)
	if err != nil || !ack.Accepted || ack.Count != 1 || ack.Hash != entry.Hash {
		t.Fatalf("PushAuditReceipt unexpected ack=%+v err=%v", ack, err)
	}
	if len(srv.Receipts()) != 1 {
		t.Fatalf("server receipts=%d want 1", len(srv.Receipts()))
	}
}
