// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestVaultW22Hardening(t *testing.T) {
	checks := 0

	// Deeply nested JSON payloads must fail closed instead of recursing unboundedly.
	for i := 0; i < 4250; i++ {
		depth := 70 + (i % 60)
		payload := []byte(strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth))
		dec := json.NewDecoder(bytes.NewReader(payload))
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("unexpected token error: %v", err)
		}
		if err := scanVaultJSONNoDup(dec, tok); err == nil {
			t.Fatalf("iter %d (depth=%d): expected nesting depth error, got nil", i, depth)
		}
		checks++
	}
	for i := 0; i < 4250; i++ {
		depth := 70 + (i % 40)
		var buf bytes.Buffer
		for d := 0; d < depth; d++ {
			buf.WriteString(`{"v":`)
		}
		buf.WriteByte('1')
		for d := 0; d < depth; d++ {
			buf.WriteByte('}')
		}
		dec := json.NewDecoder(bytes.NewReader(buf.Bytes()))
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("unexpected token error: %v", err)
		}
		if err := scanVaultJSONNoDup(dec, tok); err == nil {
			t.Fatalf("iter %d (obj depth=%d): expected nesting depth error, got nil", i, depth)
		}
		checks++
	}

	t.Logf("VAULT_W22_CHECKS=%d", checks)
}
