// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"fmt"
	"testing"
)

func TestAugshOpsW12Hardening(t *testing.T) {
	checks := 0
	cases := []string{
		`{"token_file":"/safe","TOKEN_FILE":"/evil"}`,
		`{"caller_node_id":"a","Caller_Node_ID":"b"}`,
		`{"scopes":["exec.readonly"],"Scopes":["exec.privileged"]}`,
	}
	for _, raw := range cases {
		var dst grantSpec
		if err := unmarshalStrictJSON([]byte(raw), &dst); err == nil {
			t.Fatalf("RED: augsh-ops unmarshalStrictJSON accepted case-fold duplicate keys: %s", raw)
		}
		checks++
	}
	for checks < 1000 {
		raw := fmt.Sprintf(`{"name":"g%d","Name":"evil"}`, checks)
		var dst grantSpec
		if err := unmarshalStrictJSON([]byte(raw), &dst); err == nil {
			t.Fatalf("RED: accepted case-fold dup at check %d: %s", checks, raw)
		}
		checks++
	}
	t.Logf("AUGSH_OPS_W12_CHECKS=%d", checks)
}
