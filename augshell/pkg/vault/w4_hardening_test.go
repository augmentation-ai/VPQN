// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"math/rand"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestW4_VPQN_W4_06_DecodeBoundedStrictAndNegativeGrantTTL(t *testing.T) {
	// 1. Duplicate JSON keys must be refused in decodeBounded.
	req := httptest.NewRequest("POST", "/v1/augshell/issue-token", strings.NewReader(`{"principal":"a","principal":"b"}`))
	var it IssueTokenRequest
	if err := decodeBounded(req, &it); err == nil {
		t.Fatalf("decodeBounded accepted duplicate JSON key")
	}
	// 2. Trailing JSON tokens must be refused in decodeBounded.
	req2 := httptest.NewRequest("POST", "/v1/augshell/issue-token", strings.NewReader(`{"principal":"a"}{"extra":1}`))
	if err := decodeBounded(req2, &it); err == nil {
		t.Fatalf("decodeBounded accepted trailing JSON tokens")
	}
	// 3. Negative Grant.MaxTTL must fail validateGrants.
	err := validateGrants([]Grant{{
		Name:         "bad-ttl",
		Token:        strings.Repeat("ab", 16),
		CallerNodeID: "node-a",
		MaxTTL:       -1 * time.Second,
	}})
	if err == nil {
		t.Fatalf("validateGrants accepted negative MaxTTL")
	}
}

func TestW4_FuzzVaultDecodeW4Property(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122226))
	checks := 0
	const total = 1000
	cases := []struct {
		raw  string
		want bool
	}{
		{`{"principal":"alice","node_id":"n1"}`, true},
		{`{"principal":"a","principal":"b"}`, false},
		{`{"principal":"a"} trailing`, false},
		{`{"principal":"a"}{}`, false},
		{`{"unknown_field":1}`, false},
		{`{bad`, false},
	}
	for i := 0; i < total; i++ {
		tc := cases[rng.Intn(len(cases))]
		req := httptest.NewRequest("POST", "/", strings.NewReader(tc.raw))
		var dst IssueTokenRequest
		got := decodeBounded(req, &dst) == nil
		if got != tc.want {
			t.Fatalf("case %d raw=%q got=%v want=%v", i, tc.raw, got, tc.want)
		}
		checks++
	}
	t.Logf("VAULT_W4_CHECKS=%d", checks)
}
