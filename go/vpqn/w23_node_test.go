package vpqn

import (
	"context"
	"testing"
)

func TestNodeW23Hardening(t *testing.T) {
	checks := 0

	orig := logoutEvery
	defer func() { logoutEvery = orig }()

	// Nil *Node and non-positive logoutEvery must not panic inside watchLogout().
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var nilNode *Node
	zeroNode := &Node{}
	for i := 0; i < 4000; i++ {
		logoutEvery = 0
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: nilNode.watchLogout panicked: %v", i, r)
				}
			}()
			nilNode.watchLogout(ctx)
		}()
		checks++

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: zeroNode.watchLogout panicked: %v", i, r)
				}
			}()
			zeroNode.watchLogout(ctx)
		}()
		checks++
	}

	t.Logf("NODE_W23_CHECKS=%d", checks)
}
