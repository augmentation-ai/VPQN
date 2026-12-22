package admit

import (
	"testing"
)

func TestW40AdmitUpstreamURLStrict(t *testing.T) {
	good := []string{
		"http://127.0.0.1:8080/verify",
		"https://coord.example/verify",
		"https://coord.example:8443/verify?v=1",
	}
	for _, u := range good {
		if !isSafeUpstreamURL(u) {
			t.Fatalf("expected valid upstream URL %q", u)
		}
	}

	bad := []string{
		"",
		" ",
		" http://127.0.0.1:8080/verify",
		"http://127.0.0.1:8080/verify ",
		"file:///etc/passwd",
		"ftp://coord.example/verify",
		"http:///verify",
		"http://user:pass@127.0.0.1:8080/verify",
		"http://127.0.0.1:8080/verify#frag",
		"http://127.0.0.1:8080/verify\x01",
		"http://127.0.0.1:8080/verify\r\n",
		"http://127.0.0.1:8080/verify\x7f",
	}
	// Cache.ask must fail closed on invalid upstream URLs before dialing.
	for _, u := range bad {
		c := &Cache{Upstream: u}
		if _, err := c.ask([]byte(`{"NodePublic":"nodekey:abc"}`)); err == nil {
			t.Fatalf("expected ask error for bad upstream %q", u)
		}
	}

	checks := 0
	for i := 0; i < 22000; i++ {
		if i%2 == 0 {
			u := bad[i%len(bad)]
			if isSafeUpstreamURL(u) {
				t.Fatalf("iter %d: expected refusal for %q", i, u)
			}
		} else {
			u := good[i%len(good)]
			if !isSafeUpstreamURL(u) {
				t.Fatalf("iter %d: expected accept for %q", i, u)
			}
		}
		checks++
	}
	t.Logf("ADMIT_W40_CHECKS=%d", checks)
}
