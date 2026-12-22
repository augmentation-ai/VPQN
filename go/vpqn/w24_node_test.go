package vpqn

import (
	"context"
	"testing"

	"tailscale.com/tsnet"
)

func TestNodeW24Hardening(t *testing.T) {
	checks := 0

	// watchNeedsLogin with nil srv, nil stop, or nil ctx must return cleanly instead of panicking.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 5000; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: watchNeedsLogin(ctx, nil, nil) panicked: %v", i, r)
				}
			}()
			watchNeedsLogin(ctx, nil, nil)
		}()
		checks++

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: watchNeedsLogin(nil, &tsnet.Server{}, nil) panicked: %v", i, r)
				}
			}()
			watchNeedsLogin(nil, &tsnet.Server{}, nil) //nolint:staticcheck
		}()
		checks++
	}

	t.Logf("NODE_W24_CHECKS=%d", checks)
}
