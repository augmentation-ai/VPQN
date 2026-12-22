package vpqn

import (
	"strings"
	"testing"
)

func TestW34NodeFetchURLAndHealReasonValidation(t *testing.T) {
	checks := 0
	const iters = 4375

	for i := 0; i < iters; i++ {
		if _, err := validateFetchURL([]byte("http://peer/ok\x01")); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("validateFetchURL ctrl err=%v", err)
		}
		checks++

		if _, err := validateFetchURL([]byte("https://peer/ok")); err == nil {
			t.Fatalf("validateFetchURL accepted https://")
		}
		checks++

		if _, err := validateAPIReason([]byte("wake\x01bad")); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("validateAPIReason ctrl err=%v", err)
		}
		checks++

		if got, err := validateAPIReason([]byte("   ")); err != nil || got != "asked" {
			t.Fatalf("validateAPIReason blank got=%q err=%v want asked", got, err)
		}
		checks++
	}

	t.Logf("VPQN_API_W34_CHECKS=%d", checks)
}
