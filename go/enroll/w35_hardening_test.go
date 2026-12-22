package enroll

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestW35EnrollAuthedRejectsWhitespaceAndCtrlSecret(t *testing.T) {
	checks := 0
	const iters = 9250

	sSpace := &Server{Secret: "   "}
	reqSpace := httptest.NewRequest(http.MethodPost, "/v1/enroll", nil)
	reqSpace.Header.Set("Authorization", "Bearer    ")

	sCtrl := &Server{Secret: "fix\x01" + strings.Repeat("z", 12)}
	reqCtrl := httptest.NewRequest(http.MethodPost, "/v1/enroll", nil)
	reqCtrl.Header.Set("Authorization", "Bearer "+sCtrl.Secret)

	for i := 0; i < iters; i++ {
		if sSpace.authed(reqSpace) {
			t.Fatalf("authed accepted whitespace-only Secret")
		}
		checks++
		if sCtrl.authed(reqCtrl) {
			t.Fatalf("authed accepted control-char Secret")
		}
		checks++
	}

	t.Logf("ENROLL_W35_CHECKS=%d", checks)
}
