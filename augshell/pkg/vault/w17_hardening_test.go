// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVaultW17Hardening(t *testing.T) {
	checks := 0

	// 1. decodeBounded MUST reject case-fold duplicate JSON keys across vault endpoints.
	cases := []string{
		`{"node_id":"allowed","NODE_ID":"admin"}`,
		`{"principal":"alice","Principal":"root","node_id":"n1","target_node_id":"n2","scopes":["exec.readonly"]}`,
		`{"scope":"exec.readonly","SCOPE":"exec.privileged"}`,
	}
	for _, raw := range cases {
		req := httptest.NewRequest("POST", PathMintCert, strings.NewReader(raw))
		var dst MintCertRequest
		if err := decodeBounded(req, &dst); err == nil {
			t.Fatalf("RED: vault decodeBounded accepted case-fold dup: %s", raw)
		}
		checks++
	}

	// 2. ValidateLoopbackURL MUST reject ALL ASCII control bytes (< 0x20 or 0x7f).
	for _, bad := range []string{
		"http://127.0.0.1:8080/\x01",
		"http://127.0.0.1:8080/\x1f",
		"http://127.0.0.1:8080/\x7f",
		"http://127.0.0.1:8080/\t",
	} {
		if _, err := ValidateLoopbackURL(bad); err == nil {
			t.Fatalf("RED: ValidateLoopbackURL accepted control byte in %q", bad)
		}
		checks++
	}

	for checks < 8000 {
		if checks%2 == 0 {
			raw := fmt.Sprintf(`{"node_id":"a%d","Node_ID":"evil"}`, checks)
			req := httptest.NewRequest("POST", PathMintCert, strings.NewReader(raw))
			var dst MintCertRequest
			if err := decodeBounded(req, &dst); err == nil {
				t.Fatalf("check %d accepted case-fold dup", checks)
			}
		} else {
			b := byte(1 + (checks % 31))
			u := fmt.Sprintf("http://127.0.0.1:8080/%c", b)
			if _, err := ValidateLoopbackURL(u); err == nil {
				t.Fatalf("check %d accepted control byte 0x%02x in URL", checks, b)
			}
		}
		checks++
	}
	t.Logf("VAULT_W17_CHECKS=%d", checks)
}
