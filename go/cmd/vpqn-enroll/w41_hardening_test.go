package main

import (
	"context"
	"strings"
	"testing"
)

func TestW41VPQNEnrollRevokeKeysStrict(t *testing.T) {
	// Outer whitespace in secret must fail closed.
	for _, s := range []string{" secret-123", "secret-123 ", "\tsecret-123"} {
		if err := revokeKeys(context.Background(), []string{"http://127.0.0.1:1"}, s, []string{"nodekey:abc"}); err == nil {
			t.Fatalf("expected revokeKeys refusal for padded secret %q", s)
		}
	}
	// Control chars in node keys must fail closed.
	for _, k := range []string{"nodekey:abc\n", "nodekey:abc\x00", "nodekey:abc\x7f"} {
		if err := revokeKeys(context.Background(), []string{"http://127.0.0.1:1"}, "secret-123456", []string{k}); err == nil {
			t.Fatalf("expected revokeKeys refusal for bad key %q", k)
		}
	}
	// Outer whitespace in admit URLs must fail closed (no silent TrimSpace).
	badURLs := []string{
		" http://127.0.0.1:1",
		"http://127.0.0.1:1 ",
		"http://127.0.0.1:1\t",
	}
	checks := 0
	for i := 0; i < 23000; i++ {
		if i%2 == 0 {
			u := badURLs[i%len(badURLs)]
			if err := revokeKeys(context.Background(), []string{u}, "secret-123456", []string{"nodekey:abc"}); err == nil ||
				(!strings.Contains(err.Error(), "invalid admit URL") && !strings.Contains(err.Error(), "control character")) {
				t.Fatalf("iter %d: expected admit URL refusal for %q, got %v", i, u, err)
			}
		} else {
			if err := revokeKeys(context.Background(), []string{"http://127.0.0.1:1"}, " secret-123456", []string{"nodekey:abc"}); err == nil {
				t.Fatalf("iter %d: expected secret refusal", i)
			}
		}
		checks++
	}
	t.Logf("VPQN_ENROLL_W41_CHECKS=%d", checks)
}
