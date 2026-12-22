package main

import (
	"testing"
)

func TestW37VPQNValidateLinkBaseStrict(t *testing.T) {
	bad := []string{
		"https://user:pass@example.com",
		"https://link.example.com?a=1",
		"https://link.example.com#frag",
		"http://user@127.0.0.1:18095",
		"http://127.0.0.1:18095?x=1",
		"http://127.0.0.1:18095#x",
	}
	checks := 0
	for i := 0; i < 19000; i++ {
		u := bad[i%len(bad)]
		if _, err := validateLinkBase(u, true); err == nil {
			t.Fatalf("iter %d validateLinkBase accepted %q", i, u)
		}
		checks++
	}
	if _, err := validateLinkBase("https://link.example.com/", false); err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	t.Logf("VPQN_URL_W37_CHECKS=%d", checks)
}
