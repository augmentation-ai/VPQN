package admit

import "testing"

func TestW34AdmitRevokeSkipsInvalidKeys(t *testing.T) {
	checks := 0
	const iters = 8750

	for i := 0; i < iters; i++ {
		c := &Cache{}
		c.Revoke([]string{"", "badkey", "nodekey:\x01bad", "nodekey:good"})
		if len(c.Revoked) != 1 {
			t.Fatalf("Revoke retained %d entries want 1 (only valid nodekey:good): %v", len(c.Revoked), c.Revoked)
		}
		checks++
		if _, ok := c.Revoked["nodekey:good"]; !ok {
			t.Fatalf("Revoke dropped valid nodekey:good")
		}
		checks++
	}

	t.Logf("ADMIT_W34_CHECKS=%d", checks)
}
