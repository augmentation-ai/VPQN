package linknet

import (
	"bytes"
	"strings"
	"testing"
)

func TestLinknetW23Hardening(t *testing.T) {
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
			buf.WriteString(`{"l":`)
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

	t.Logf("LINKNET_W23_CHECKS=%d", checks)
}
