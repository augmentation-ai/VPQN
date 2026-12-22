package main

import (
	"strings"
	"testing"
)

func TestVPQNEnrollW25Hardening(t *testing.T) {
	checks := 0

	// 1. revokeKeys with nil ctx must not panic inside http.NewRequestWithContext.
	for i := 0; i < 5500; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: revokeKeys(nil ctx) panicked: %v", i, r)
				}
			}()
			err := revokeKeys(nil, []string{"http://127.0.0.1:1"}, "secret-value-12345", []string{"nodekey:abc"}) //nolint:staticcheck
			if err == nil {
				t.Fatalf("expected error from revokeKeys")
			}
		}()
		checks++

		// 2. readSecretFile must reject blank and control-character paths explicitly.
		badPath := "   "
		if i%2 == 1 {
			badPath = "/tmp/bad\x00path"
		}
		_, err := readSecretFile(badPath)
		if err == nil || (!strings.Contains(err.Error(), "empty") && !strings.Contains(err.Error(), "control")) {
			t.Fatalf("iter %d: expected explicit empty/control path error, got: %v", i, err)
		}
		checks++
	}

	t.Logf("VPQN_ENROLL_W25_CHECKS=%d", checks)
}
