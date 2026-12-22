package vpqn

import (
	"bytes"
	"strings"
	"testing"
)

func TestEventLogW22Hardening(t *testing.T) {
	checks := 0

	// Deeply nested JSON inside an event line must fail closed instead of recursing unboundedly.
	for i := 0; i < 4250; i++ {
		depth := 70 + (i % 40)
		var buf bytes.Buffer
		for d := 0; d < depth; d++ {
			buf.WriteString(`{"d":`)
		}
		buf.WriteByte('1')
		for d := 0; d < depth; d++ {
			buf.WriteByte('}')
		}
		if err := rejectDupJSONKeys(buf.Bytes()); err == nil {
			t.Fatalf("iter %d (obj depth=%d): expected nesting depth error, got nil", i, depth)
		}
		checks++
	}
	for i := 0; i < 4250; i++ {
		depth := 70 + (i % 40)
		payload := []byte(`{"data":` + strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth) + `}`)
		if err := rejectDupJSONKeys(payload); err == nil {
			t.Fatalf("iter %d (arr depth=%d): expected nesting depth error, got nil", i, depth)
		}
		checks++
	}

	t.Logf("EVENTLOG_W22_CHECKS=%d", checks)
}
