// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"bytes"
	"strings"
	"testing"
)

func TestAuditW22Hardening(t *testing.T) {
	checks := 0

	// Deeply nested JSON objects must fail closed instead of recursing unboundedly.
	for i := 0; i < 4250; i++ {
		depth := 70 + (i % 40)
		var buf bytes.Buffer
		for d := 0; d < depth; d++ {
			buf.WriteString(`{"k":`)
		}
		buf.WriteByte('0')
		for d := 0; d < depth; d++ {
			buf.WriteByte('}')
		}
		err := rejectDuplicateJSONKeys(buf.Bytes())
		if err == nil {
			t.Fatalf("iter %d (depth=%d): expected nesting depth error, got nil", i, depth)
		}
		checks++
	}
	// Array nesting inside root object.
	for i := 0; i < 4250; i++ {
		depth := 70 + (i % 40)
		payload := []byte(`{"a":` + strings.Repeat("[", depth) + "1" + strings.Repeat("]", depth) + `}`)
		err := rejectDuplicateJSONKeys(payload)
		if err == nil {
			t.Fatalf("iter %d (arr depth=%d): expected nesting depth error, got nil", i, depth)
		}
		checks++
	}

	t.Logf("AUDIT_W22_CHECKS=%d", checks)
}
