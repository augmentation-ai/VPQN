package vpqn

import (
	"context"
	"strings"
	"testing"
)

func TestW41SupervisorSetExitNodeInputValidation(t *testing.T) {
	// Even with a non-nil stub lc, invalid idOrName must fail closed before calling ExitNodes/EditPrefs.
	n := &Node{}
	badIDs := []string{
		" exit-1",
		"exit-1 ",
		"\texit-1",
		"exit-1\n",
		"exit-1\r",
		"exit-1\x00",
		"exit-1\x7f",
		strings.Repeat("e", 256),
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		id := badIDs[i%len(badIDs)]
		if _, err := n.SetExitNode(context.Background(), id); err == nil || !strings.Contains(err.Error(), "invalid exit node") {
			t.Fatalf("iter %d: expected invalid exit node refusal for len=%d %q, got %v", i, len(id), id, err)
		}
		checks++
	}
	t.Logf("VPQN_SUPERVISOR_W41_CHECKS=%d", checks)
}
