package admit

import (
	"bytes"
	"testing"
)

func TestW35AdmitDecideMaxBodyBounds(t *testing.T) {
	checks := 0
	const iters = 9250

	c := &Cache{}
	huge := append([]byte(`{"NodePublic":"nodekey:aa","Source":"`), bytes.Repeat([]byte("a"), 5000)...)
	huge = append(huge, []byte(`"}`)...)

	for i := 0; i < iters; i++ {
		if allow, how := c.Decide(nil); allow || how != "bad-request" {
			t.Fatalf("Decide(nil) got (%v, %q) want (false, bad-request)", allow, how)
		}
		checks++
		if allow, how := c.Decide(huge); allow || how != "bad-request" {
			t.Fatalf("Decide(huge) got (%v, %q) want (false, bad-request)", allow, how)
		}
		checks++
	}

	t.Logf("ADMIT_W35_CHECKS=%d", checks)
}
