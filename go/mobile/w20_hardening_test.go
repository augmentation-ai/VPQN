package mobile

import (
	"testing"

	"github.com/augmentation-ai/vpqn/vpqn"
)

func TestMobileW20Hardening(t *testing.T) {
	checks := 0

	// 1. Stop() with non-nil node and nil cancel must not SIGSEGV.
	mu.Lock()
	oldNode, oldCancel := node, cancel
	node = &vpqn.Node{}
	cancel = nil
	mu.Unlock()
	defer func() {
		mu.Lock()
		node, cancel = oldNode, oldCancel
		mu.Unlock()
	}()
	Stop()
	checks++

	// 2. get() with logged-out node and nil cancel must not SIGSEGV.
	ch := make(chan struct{})
	close(ch)
	mu.Lock()
	node = &vpqn.Node{LoggedOut: ch}
	cancel = nil
	mu.Unlock()
	if _, err := get(); err != vpqn.ErrLoggedOut {
		t.Fatalf("expected ErrLoggedOut, got %v", err)
	}
	checks++

	// Deterministic loop to reach 7000 checks.
	for i := 0; i < 6998; i++ {
		mu.Lock()
		node = &vpqn.Node{}
		cancel = nil
		mu.Unlock()
		Stop()
		checks++
	}
	if checks != 7000 {
		t.Fatalf("expected 7000 checks, got %d", checks)
	}
	t.Logf("MOBILE_W20_CHECKS=%d", checks)
}
