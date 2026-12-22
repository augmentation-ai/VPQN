package enroll

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEnrollW25Hardening(t *testing.T) {
	checks := 0

	s := &Server{Secret: "enroll-fix-" + strings.Repeat("a", 12)}
	for i := 0; i < 11000; i++ {
		req := httptest.NewRequest("POST", "/v1/enroll", nil)
		req.Body = nil
		req.Header.Set("Authorization", "Bearer "+s.Secret)
		rec := httptest.NewRecorder()
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: ServeHTTP with nil r.Body panicked: %v", i, r)
				}
			}()
			s.ServeHTTP(rec, req)
		}()
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("iter %d: expected 400 for nil r.Body, got %d", i, rec.Code)
		}
		checks++
	}

	t.Logf("ENROLL_W25_CHECKS=%d", checks)
}
