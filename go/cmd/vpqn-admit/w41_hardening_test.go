package main

import (
	"testing"
)

func TestW41VPQNAdmitUpstreamURLValidation(t *testing.T) {
	good := []string{
		"http://127.0.0.1:8080/verify",
		"https://coord.example/verify",
		"https://coord.example:8443/verify?v=1",
	}
	for _, u := range good {
		if err := validateUpstreamURL(u); err != nil {
			t.Fatalf("expected valid upstream URL %q, got %v", u, err)
		}
	}
	bad := []string{
		"",
		" ",
		" http://127.0.0.1:8080/verify",
		"http://127.0.0.1:8080/verify ",
		"ftp://coord.example/verify",
		"file:///etc/passwd",
		"http:///verify",
		"http://user:pass@127.0.0.1:8080/verify",
		"http://127.0.0.1:8080/verify#frag",
		"http://127.0.0.1:8080/verify\x01",
		"http://127.0.0.1:8080/verify\r\n",
		"http://127.0.0.1:8080/verify\x7f",
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		if i%2 == 0 {
			u := bad[i%len(bad)]
			if err := validateUpstreamURL(u); err == nil {
				t.Fatalf("iter %d: expected refusal for %q", i, u)
			}
		} else {
			u := good[i%len(good)]
			if err := validateUpstreamURL(u); err != nil {
				t.Fatalf("iter %d: valid URL rejected: %v", i, err)
			}
		}
		checks++
	}
	t.Logf("VPQN_ADMIT_W41_CHECKS=%d", checks)
}
