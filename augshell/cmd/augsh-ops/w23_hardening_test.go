// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestAugshOpsW23Hardening(t *testing.T) {
	checks := 0

	for i := 0; i < 4000; i++ {
		depth := 70 + (i % 50)
		payload := []byte(strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth))
		var dst any
		if err := unmarshalStrictJSON(payload, &dst); err == nil {
			t.Fatalf("iter %d (arr depth=%d): expected nesting depth error, got nil", i, depth)
		}
		checks++
	}
	for i := 0; i < 4000; i++ {
		depth := 70 + (i % 40)
		var buf bytes.Buffer
		for d := 0; d < depth; d++ {
			buf.WriteString(`{"g":`)
		}
		buf.WriteByte('1')
		for d := 0; d < depth; d++ {
			buf.WriteByte('}')
		}
		var dst any
		if err := unmarshalStrictJSON(buf.Bytes(), &dst); err == nil {
			t.Fatalf("iter %d (obj depth=%d): expected nesting depth error, got nil", i, depth)
		}
		checks++
	}

	t.Logf("AUGSH_OPS_W23_CHECKS=%d", checks)
}
