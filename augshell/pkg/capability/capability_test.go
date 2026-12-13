// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestCapabilityTokenMintVerifyAndEnforcement(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)

	if _, err := Mint(priv, "agent-1", "cli-1", "srv-1", []string{"root.wildcard"}, now, 5*time.Minute); !errors.Is(err, ErrUnknownScope) {
		t.Fatalf("expected ErrUnknownScope, got %v", err)
	}
	if _, err := Mint(priv, "agent-1", "cli-1", "srv-1", []string{ScopeExecReadonly}, now, 20*time.Minute); !errors.Is(err, ErrTokenBadTTL) {
		t.Fatalf("expected ErrTokenBadTTL, got %v", err)
	}

	tok, err := Mint(priv, "agent-1", "cli-1", "srv-1", []string{ScopeADBLogcat, ScopeExecReadonly}, now, 10*time.Minute)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if err := tok.Verify(pub, now.Add(time.Minute), "cli-1", "srv-1", ScopeExecReadonly); err != nil {
		t.Fatalf("expected valid scope pass, got %v", err)
	}
	if err := tok.Verify(pub, now.Add(time.Minute), "cli-1", "srv-1", ScopeADBInstall); !errors.Is(err, ErrScopeDenied) {
		t.Fatalf("expected ErrScopeDenied for ungranted adb.install, got %v", err)
	}
	if err := tok.Verify(pub, now.Add(time.Minute), "evil-cli", "srv-1", ScopeExecReadonly); !errors.Is(err, ErrNodeMismatch) {
		t.Fatalf("expected ErrNodeMismatch, got %v", err)
	}
	if err := tok.Verify(pub, now.Add(11*time.Minute), "cli-1", "srv-1", ScopeExecReadonly); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
	// Tampering scope fails signature verification.
	tampered := tok
	tampered.Scopes = []string{ScopeDeployBundle}
	if err := tampered.Verify(pub, now.Add(time.Minute), "cli-1", "srv-1", ScopeDeployBundle); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected ErrBadSignature on tampered scopes, got %v", err)
	}
	if RequiresBiometric(ScopeExecReadonly) || RequiresBiometric(ScopeADBLogcat) {
		t.Fatalf("routine scopes must not require biometric step-up")
	}
	if !RequiresBiometric(ScopeDeployBundle) || !RequiresBiometric(ScopeADBInstall) || !RequiresBiometric(ScopeADBShell) {
		t.Fatalf("privileged scopes MUST require biometric step-up")
	}
}
