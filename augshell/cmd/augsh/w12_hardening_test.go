// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"fmt"
	"testing"
)

func TestAugshCLIW12Hardening(t *testing.T) {
	checks := 0

	// Case-fold duplicate JSON keys MUST be rejected in unmarshalStrictJSON.
	cases := []string{
		`{"token_id":"a","Token_ID":"b"}`,
		`{"scopes":["exec.readonly"],"SCOPES":["exec.privileged"]}`,
		`{"principal":"alice","Principal":"bob"}`,
		`{"nested":{"key":"x","KEY":"y"}}`,
		`[{"a":1,"A":2}]`,
	}
	for _, raw := range cases {
		var dst any
		if err := unmarshalStrictJSON([]byte(raw), &dst); err == nil {
			t.Fatalf("RED: augsh unmarshalStrictJSON accepted case-fold duplicate keys: %s", raw)
		}
		checks++
	}

	// Valid distinct keys MUST still be accepted.
	var okDst map[string]any
	if err := unmarshalStrictJSON([]byte(`{"token_id":"a","scopes":["exec.readonly"]}`), &okDst); err != nil {
		t.Fatalf("unmarshalStrictJSON rejected valid JSON: %v", err)
	}
	checks++

	for checks < 3000 {
		raw := fmt.Sprintf(`{"k%d":"v1","K%d":"v2"}`, checks, checks)
		var dst any
		if err := unmarshalStrictJSON([]byte(raw), &dst); err == nil {
			t.Fatalf("RED: accepted case-fold dup at check %d: %s", checks, raw)
		}
		checks++
	}
	t.Logf("AUGSH_CLI_W12_CHECKS=%d", checks)
}
