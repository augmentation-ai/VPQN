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

	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

func TestW36VaultControlCharsAndPrevHash(t *testing.T) {
	ca, err := cert.NewCA("w36-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, bioPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prompted := 0
	g := Grant{
		Name:          "w36",
		Token:         "w36-tok-" + strings.Repeat("a", 16),
		CallerNodeID:  "cli",
		TargetNodeIDs: []string{"srv"},
		Scopes:        []string{capability.ScopeExecPrivileged},
	}
	s := &Server{
		cfg: ServerConfig{
			Grants:   []Grant{g},
			CA:       ca,
			BioKeyID: "bio-1",
			BioPriv:  bioPriv,
			Approver: func(context.Context, BiometricApproveRequest) (bool, error) {
				prompted++
				return true, nil
			},
		},
	}
	sha := strings.Repeat("a", 64)
	checks := 0
	for i := 0; i < 18000; i++ {
		if i%2 == 0 {
			reason := "ok\x01inject"
			if i%4 == 2 {
				reason = "ok\nline"
			}
			body, _ := json.Marshal(BiometricApproveRequest{
				Scope:        capability.ScopeExecPrivileged,
				CallerNodeID: "cli",
				TargetNodeID: "srv",
				TargetSHA256: sha,
				TTLSeconds:   30,
				Reason:       reason,
			})
			req := httptest.NewRequest(http.MethodPost, PathBiometricApprove, bytes.NewReader(body))
			req = req.WithContext(context.WithValue(req.Context(), grantCtxKey{}, &s.cfg.Grants[0]))
			rr := httptest.NewRecorder()
			s.handleBiometricApprove(rr, req)
			if rr.Code != http.StatusBadRequest || prompted != 0 {
				t.Fatalf("iter %d biometric reason code=%d prompted=%d want 400/0", i, rr.Code, prompted)
			}
		} else {
			entry := audit.Entry{Seq: 1, Decision: "ALLOW", Hash: sha}
			switch (i / 2) % 4 {
			case 0:
				entry.Decision = "ALLOW\x01"
			case 1:
				entry.CallerNodeID = "cli\x7f"
			case 2:
				entry.Action = "run\nfake"
			case 3:
				entry.PrevHash = "NOT-HEX-64"
			}
			body, _ := json.Marshal(entry)
			req := httptest.NewRequest(http.MethodPost, PathAuditReceipt, bytes.NewReader(body))
			rr := httptest.NewRecorder()
			s.handleAuditReceipt(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("iter %d audit receipt code=%d want 400 entry=%+v", i, rr.Code, entry)
			}
		}
		checks++
	}
	t.Logf("VAULT_W36_CHECKS=%d", checks)
}
