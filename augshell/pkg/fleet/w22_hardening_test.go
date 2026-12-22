// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"bytes"
	"strings"
	"testing"
)

func TestFleetW22Hardening(t *testing.T) {
	checks := 0

	// Deeply nested JSON must fail closed before exhausting stack/memory.
	for i := 0; i < 4250; i++ {
		depth := 70 + (i % 60)
		payload := []byte(strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth))
		err := rejectDuplicateJSONKeysOpts(payload, true)
		if err == nil {
			t.Fatalf("iter %d (depth=%d): expected nesting depth error, got nil", i, depth)
		}
		checks++
	}
	// Object nesting variant.
	for i := 0; i < 4250; i++ {
		depth := 70 + (i % 40)
		var buf bytes.Buffer
		for d := 0; d < depth; d++ {
			buf.WriteString(`{"a":`)
		}
		buf.WriteByte('1')
		for d := 0; d < depth; d++ {
			buf.WriteByte('}')
		}
		err := rejectDuplicateJSONKeysOpts(buf.Bytes(), false)
		if err == nil {
			t.Fatalf("iter %d (obj depth=%d): expected nesting depth error, got nil", i, depth)
		}
		checks++
	}

	t.Logf("FLEET_W22_CHECKS=%d", checks)
}
