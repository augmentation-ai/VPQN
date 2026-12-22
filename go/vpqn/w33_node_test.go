package vpqn

import (
	"strings"
	"testing"
)

func TestW33NodeDialAndDialPQValidation(t *testing.T) {
	checks := 0
	const iters = 4000

	n := &Node{}
	for i := 0; i < iters; i++ {
		if _, err := n.Dial(nil, "tcp", "127.0.0.1:80"); err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("Dial nil node err=%v", err)
		}
		checks++

		if _, err := n.Dial(nil, "", "127.0.0.1:80"); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("Dial empty network err=%v", err)
		}
		checks++

		if _, err := n.DialPQ(nil, "127.0.0.1:8443\x01", ""); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("DialPQ ctrl addr err=%v", err)
		}
		checks++

		if _, err := n.DialPQ(nil, "127.0.0.1:8443", "bad\x01pin"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("DialPQ ctrl pin err=%v", err)
		}
		checks++
	}

	t.Logf("VPQN_NODE_W33_CHECKS=%d", checks)
}
