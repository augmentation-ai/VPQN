// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package biometric

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

func TestBiometricHashBindingTTLAndReplayRejection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var mu sync.Mutex
	cur := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	v := NewVerifier(map[string]ed25519.PublicKey{"hw-keystore-1": pub}, nowFn)

	cmdHash, err := NormalizeCommand([]string{"deploy", "--bundle", "release-01"})
	if err != nil {
		t.Fatalf("NormalizeCommand: %v", err)
	}
	otherHash, _ := NormalizeCommand([]string{"deploy", "--bundle", "release-02"})

	// >60s TTL MUST fail closed at Sign time.
	if _, err := Sign(priv, "hw-keystore-1", capability.ScopeDeployBundle, "cli-1", "srv-1", cmdHash, cur, 61*time.Second); !errors.Is(err, ErrTTLTooLong) {
		t.Fatalf("expected ErrTTLTooLong for 61s, got %v", err)
	}

	// Valid 60s assertion passes ONCE, then replay is rejected!
	a, err := Sign(priv, "hw-keystore-1", capability.ScopeDeployBundle, "cli-1", "srv-1", cmdHash, cur, 60*time.Second)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// Wrong hash MUST fail BEFORE consuming nonce.
	if err := v.Verify(a, capability.ScopeDeployBundle, "cli-1", "srv-1", otherHash); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch, got %v", err)
	}
	// Exact hash passes!
	if err := v.Verify(a, capability.ScopeDeployBundle, "cli-1", "srv-1", cmdHash); err != nil {
		t.Fatalf("expected valid assertion pass, got %v", err)
	}
	// Replay of exact same assertion MUST fail closed!
	if err := v.Verify(a, capability.ScopeDeployBundle, "cli-1", "srv-1", cmdHash); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Expired (>60s) assertion MUST fail closed!
	a2, err := Sign(priv, "hw-keystore-1", capability.ScopeADBInstall, "cli-1", "phone-1", HashPayload([]byte("apk-bytes")), cur, 60*time.Second)
	if err != nil {
		t.Fatalf("Sign a2: %v", err)
	}
	mu.Lock()
	cur = cur.Add(61 * time.Second)
	mu.Unlock()
	if err := v.Verify(a2, capability.ScopeADBInstall, "cli-1", "phone-1", HashPayload([]byte("apk-bytes"))); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired after 61s, got %v", err)
	}
}
