package vpqn

import "testing"

func TestW35VPQNIsBearerAuthorizedBlankAndCtrl(t *testing.T) {
	checks := 0
	const iters = 4625

	for i := 0; i < iters; i++ {
		if isBearerAuthorized("Bearer    ", "   ") {
			t.Fatalf("isBearerAuthorized accepted whitespace-only bearer token")
		}
		checks++
		if isBearerAuthorized("Bearer "+"tok\x01en", "tok\x01en") {
			t.Fatalf("isBearerAuthorized accepted control-char bearer token")
		}
		checks++
		if isBearerAuthorized("Bearer "+"tok\x7fen", "tok\x7fen") {
			t.Fatalf("isBearerAuthorized accepted DEL bearer token")
		}
		checks++
		if !isBearerAuthorized("Bearer "+"valid-token-123", "valid-token-123") {
			t.Fatalf("isBearerAuthorized rejected valid bearer token")
		}
		checks++
	}

	t.Logf("VPQN_AUTH_W35_CHECKS=%d", checks)
}
