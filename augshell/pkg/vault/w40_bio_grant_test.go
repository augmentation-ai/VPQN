// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestW40VaultBioStrictHexAndGrantBounds(t *testing.T) {
	// validateGrants must refuse MaxTTL > capability.MaxTokenTTL and duplicate scopes.
	overTTL := []Grant{{
		Name:          "over",
		Token:         "tok-ttl-" + strings.Repeat("e", 16),
		CallerNodeID:  "cli-1",
		TargetNodeIDs: []string{"srv-1"},
		Scopes:        []string{capability.ScopeADBInstall},
		MaxTTL:        capability.MaxTokenTTL + time.Second,
	}}
	if err := validateGrants(overTTL); err == nil {
		t.Fatal("expected validateGrants refusal for MaxTTL > MaxTokenTTL")
	}

	dupScopes := []Grant{{
		Name:          "dup",
		Token:         "tok-dup-" + strings.Repeat("f", 16),
		CallerNodeID:  "cli-1",
		TargetNodeIDs: []string{"srv-1"},
		Scopes:        []string{capability.ScopeADBInstall, capability.ScopeADBInstall},
		MaxTTL:        time.Minute,
	}}
	if err := validateGrants(dupScopes); err == nil {
		t.Fatal("expected validateGrants refusal for duplicate scopes")
	}

	// handleBiometricApprove must refuse uppercase or whitespace-padded TargetSHA256 before prompting.
	ca, err := cert.NewCA("w40-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, bioPriv, _ := ed25519.GenerateKey(rand.Reader)
	prompted := 0
	s := &Server{
		cfg: ServerConfig{
			CA:         ca,
			IssuerPriv: issuerPriv,
			BioPriv:    bioPriv,
			BioKeyID:   "bio-w40",
			Grants: []Grant{{
				Name:          "ok",
				Token:         "tok-bio-" + strings.Repeat("g", 16),
				CallerNodeID:  "cli-1",
				TargetNodeIDs: []string{"srv-1"},
				Scopes:        []string{capability.ScopeADBInstall},
				MaxTTL:        time.Minute,
			}},
			Approver: func(context.Context, BiometricApproveRequest) (bool, error) {
				prompted++
				return true, nil
			},
		},
		prompts: map[*Grant]*promptState{},
	}

	goodHash := strings.Repeat("a", 64)
	badHashes := []string{
		strings.Repeat("A", 64),
		" " + goodHash,
		goodHash + " ",
		goodHash + "\n",
		strings.Repeat("g", 64),
		goodHash[:63],
	}
	for _, bh := range badHashes {
		body, _ := json.Marshal(BiometricApproveRequest{
			Scope:        capability.ScopeADBInstall,
			CallerNodeID: "cli-1",
			TargetNodeID: "srv-1",
			TargetSHA256: bh,
			TTLSeconds:   30,
		})
		req := httptest.NewRequest(http.MethodPost, PathBiometricApprove, bytes.NewReader(body))
		req = req.WithContext(context.WithValue(req.Context(), grantCtxKey{}, &s.cfg.Grants[0]))
		w := httptest.NewRecorder()
		s.handleBiometricApprove(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for hash %q, got %d body=%s", bh, w.Code, w.Body.String())
		}
	}
	if prompted != 0 {
		t.Fatalf("approver was prompted %d times on invalid hashes", prompted)
	}

	checks := 0
	for i := 0; i < 22000; i++ {
		if i%2 == 0 {
			bh := badHashes[i%len(badHashes)]
			if isStrictLowerHex64(bh) {
				t.Fatalf("iter %d: expected strict hex refusal for %q", i, bh)
			}
		} else {
			if !isStrictLowerHex64(goodHash) {
				t.Fatalf("iter %d: valid lowercase hex rejected", i)
			}
		}
		checks++
	}
	t.Logf("VAULT_BIO_GRANT_W40_CHECKS=%d", checks)
}
