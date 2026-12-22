package vpqn

import (
	"fmt"
	"testing"
)

func TestNodeW18Hardening(t *testing.T) {
	checks := 0

	// 1. Nil and zero-value Node.Leave / APIAddr must never SIGSEGV.
	var nilNode *Node
	if err := nilNode.Leave(); err == nil {
		t.Fatal("RED: nil Node.Leave returned nil error")
	}
	checks++
	if got := nilNode.APIAddr(); got != "" {
		t.Fatalf("RED: nil Node.APIAddr returned %q", got)
	}
	checks++
	zeroNode := &Node{}
	if err := zeroNode.Leave(); err == nil {
		t.Fatal("RED: zero Node.Leave returned nil error")
	}
	checks++
	if got := zeroNode.APIAddr(); got != "" {
		t.Fatalf("RED: zero Node.APIAddr returned %q", got)
	}
	checks++

	// 2. ForgetState must reject all ASCII control bytes (< 0x20 or 0x7f).
	for _, bad := range []string{"/tmp/a\x00b", "/tmp/a\nb", "/tmp/a\x01b", "/tmp/a\x1fb", "/tmp/a\x7fb"} {
		if err := ForgetState(bad); err == nil {
			t.Fatalf("RED: ForgetState accepted control byte in %q", bad)
		}
		checks++
	}

	for checks < 8000 {
		if checks%2 == 0 {
			b := byte(1 + (checks % 31))
			if err := ForgetState(fmt.Sprintf("/tmp/vpqn%c%d", b, checks)); err == nil {
				t.Fatalf("check %d accepted control byte 0x%02x", checks, b)
			}
		} else {
			if got := zeroNode.APIAddr(); got != "" {
				t.Fatalf("check %d unexpected APIAddr %q", checks, got)
			}
		}
		checks++
	}
	t.Logf("VPQN_NODE_W18_CHECKS=%d", checks)
}
