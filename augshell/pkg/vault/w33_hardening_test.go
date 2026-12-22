// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"errors"
	"strings"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/capability"
)

func TestW33VaultGrantsNameLoopbackAndNilPrompt(t *testing.T) {
	checks := 0
	const iters = 4000

	baseGrant := Grant{
		Name:          "bad\x01name",
		Token:         "0123456789" + "abcdef-tok",
		CallerNodeID:  "caller-1",
		TargetNodeIDs: []string{"target-1"},
		Principals:    []string{"alice"},
		Scopes:        []string{capability.ScopeFSRead},
	}
	srv := &Server{}

	for i := 0; i < iters; i++ {
		if err := validateGrants([]Grant{baseGrant}); !errors.Is(err, ErrBadGrant) {
			t.Fatalf("validateGrants accepted ctrl char in grant Name: err=%v", err)
		}
		checks++

		if _, err := StartLoopback("", ServerConfig{}); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("StartLoopback empty err=%v", err)
		}
		checks++

		if _, err := StartLoopback("127.0.0.1:0\x01", ServerConfig{}); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("StartLoopback ctrl err=%v", err)
		}
		checks++

		if srv.acquirePrompt(nil) {
			t.Fatalf("acquirePrompt accepted nil grant")
		}
		checks++
	}

	t.Logf("VAULT_W33_CHECKS=%d", checks)
}
