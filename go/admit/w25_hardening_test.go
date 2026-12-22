package admit

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdmitW25Hardening(t *testing.T) {
	checks := 0

	c := &Cache{Secret: "admit-fix-" + strings.Repeat("a", 12)}
	for i := 0; i < 5500; i++ {
		// /v1/revoke with nil r.Body
		req1 := httptest.NewRequest("POST", "/v1/revoke", nil)
		req1.Body = nil
		req1.Header.Set("Authorization", "Bearer "+c.Secret)
		rec1 := httptest.NewRecorder()
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: /v1/revoke with nil r.Body panicked: %v", i, r)
				}
			}()
			c.ServeHTTP(rec1, req1)
		}()
		if rec1.Code != http.StatusBadRequest {
			t.Fatalf("iter %d: expected 400 for nil r.Body on /v1/revoke, got %d", i, rec1.Code)
		}
		checks++

		// admission endpoint with nil r.Body
		req2 := httptest.NewRequest("POST", "/", nil)
		req2.Body = nil
		rec2 := httptest.NewRecorder()
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: admit ServeHTTP with nil r.Body panicked: %v", i, r)
				}
			}()
			c.ServeHTTP(rec2, req2)
		}()
		if rec2.Code != http.StatusBadRequest {
			t.Fatalf("iter %d: expected 400 for nil r.Body on /, got %d", i, rec2.Code)
		}
		checks++
	}

	t.Logf("ADMIT_W25_CHECKS=%d", checks)
}
