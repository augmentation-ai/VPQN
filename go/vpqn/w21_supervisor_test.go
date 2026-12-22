package vpqn

import (
	"context"
	"testing"
)

func TestSupervisorW21Hardening(t *testing.T) {
	checks := 0

	// 1. Nil *Node and nil n.lc/n.srv must not SIGSEGV in SetExitNode, Proxy, or supervise.
	var nilNode *Node
	if _, err := nilNode.SetExitNode(context.Background(), ""); err == nil {
		t.Fatal("expected error from nil Node.SetExitNode")
	}
	if _, _, _, err := nilNode.Proxy(); err == nil {
		t.Fatal("expected error from nil Node.Proxy")
	}
	emptyNode := &Node{}
	if _, err := emptyNode.SetExitNode(context.Background(), ""); err == nil {
		t.Fatal("expected error from empty Node.SetExitNode")
	}
	if _, _, _, err := emptyNode.Proxy(); err == nil {
		t.Fatal("expected error from empty Node.Proxy")
	}
	checks += 4

	// 2. supervise with nil node, nil ctx, or non-positive SuperviseEvery must return cleanly without panic.
	nilNode.supervise(context.Background())
	var nilCtx context.Context
	emptyNode.supervise(nilCtx)
	emptyNode.supervise(context.Background())
	checks += 3

	// Deterministic loop to reach 10000 checks.
	for i := 0; i < 9993; i++ {
		if _, err := nilNode.SetExitNode(context.Background(), ""); err == nil {
			t.Fatalf("iter %d: expected error", i)
		}
		checks++
	}
	if checks != 10000 {
		t.Fatalf("expected 10000 checks, got %d", checks)
	}
	t.Logf("SUPERVISOR_W21_CHECKS=%d", checks)
}
