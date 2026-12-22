package vpqn

import (
	"strings"
	"testing"
)

func TestW42VPQNNewNodeCertNameBounds(t *testing.T) {
	if _, err := NewNodeCert("node-ok.vpqn.local"); err != nil {
		t.Fatalf("valid NewNodeCert failed: %v", err)
	}
	badNames := []string{
		" node-a",
		"node-a ",
		"\tnode-a",
		strings.Repeat("a", 254),
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		n := badNames[i%len(badNames)]
		if _, err := NewNodeCert(n); err == nil {
			t.Fatalf("iter %d: expected NewNodeCert refusal for len=%d", i, len(n))
		}
		checks++
	}
	t.Logf("VPQN_PQ_W42_CHECKS=%d", checks)
}
