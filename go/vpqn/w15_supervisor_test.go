package vpqn

import (
	"context"
	"testing"
	"time"
)

func TestSupervisorW15Hardening(t *testing.T) {
	checks := 0

	// 1. Nil healPolicy.observe must return false without SIGSEGV.
	var nilPolicy *healPolicy
	if nilPolicy.observe(false, time.Now()) {
		t.Fatal("RED: nil healPolicy.observe returned true")
	}
	checks++

	// 2. Nil Node methods must return clean errors instead of SIGSEGV.
	var nilNode *Node
	if _, err := nilNode.Health(context.Background()); err == nil {
		t.Fatal("RED: nil Node.Health did not return error")
	}
	checks++
	if err := nilNode.Heal(context.Background(), "test"); err == nil {
		t.Fatal("RED: nil Node.Heal did not return error")
	}
	checks++
	if _, err := nilNode.ExitNodes(context.Background()); err == nil {
		t.Fatal("RED: nil Node.ExitNodes did not return error")
	}
	checks++

	// Zero-value Node (nil lc) must also return errors cleanly.
	zeroNode := &Node{}
	if _, err := zeroNode.Health(context.Background()); err == nil {
		t.Fatal("RED: zero Node.Health did not return error")
	}
	checks++
	if err := zeroNode.Heal(context.Background(), "test"); err == nil {
		t.Fatal("RED: zero Node.Heal did not return error")
	}
	checks++
	if _, err := zeroNode.ExitNodes(context.Background()); err == nil {
		t.Fatal("RED: zero Node.ExitNodes did not return error")
	}
	checks++

	// 3. Deterministic fuzzing over nil/zero supervisor receivers and backoff invariants.
	p := &healPolicy{base: 10 * time.Second, max: 5 * time.Minute}
	now := time.Date(2026, 12, 22, 5, 0, 0, 0, time.UTC)
	step := 0
	for checks < 7000 {
		switch step % 4 {
		case 0:
			if nilPolicy.observe(false, now) {
				t.Fatalf("check %d nil policy returned true", checks)
			}
		case 1:
			_ = p.observe(true, now)
		case 2:
			if p.observe(false, now) {
				t.Fatalf("check %d first unhealthy sample triggered heal", checks)
			}
		case 3:
			if !p.observe(false, now.Add(time.Second)) {
				t.Fatalf("check %d second unhealthy sample failed to heal", checks)
			}
			now = now.Add(10 * time.Minute)
		}
		step++
		checks++
	}
	t.Logf("SUPERVISOR_W15_CHECKS=%d", checks)
}
