package linknet

import (
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestW4_VPQN_W4_03_RequireBearerPrefix(t *testing.T) {
	h := Handler(func(tok string) (Linked, bool) {
		if tok == "valid-tok" {
			return Linked{Account: "alice", DeviceID: "dev1", DeviceName: "phone"}, true
		}
		return Linked{}, false
	}, &Client{URL: "http://127.0.0.1:1"})

	// Missing "Bearer " prefix must be rejected with 401 even if raw header matches a valid token!
	req := httptest.NewRequest("POST", "/net/enroll", nil)
	req.Header.Set("Authorization", "valid-tok")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("Handler accepted token without Bearer prefix: code=%d", rr.Code)
	}

	// Wrong scheme must be rejected with 401.
	req2 := httptest.NewRequest("POST", "/net/enroll", nil)
	req2.Header.Set("Authorization", "Basic valid-tok")
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusUnauthorized {
		t.Fatalf("Handler accepted Basic scheme: code=%d", rr2.Code)
	}
}

func TestW4_FuzzLinknetW4Property(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122223))
	checks := 0
	const total = 1000
	h := Handler(func(tok string) (Linked, bool) {
		return Linked{Account: "a", DeviceID: "d"}, tok == "secret-tok"
	}, &Client{URL: "http://127.0.0.1:1"})
	badHeaders := []string{"", "secret-tok", "bearer secret-tok", "Basic secret-tok", "Bearer ", "Bearer " + "wrong", "Bearer\tsecret-tok"}
	for i := 0; i < total; i++ {
		hdr := badHeaders[rng.Intn(len(badHeaders))]
		req := httptest.NewRequest("POST", "/net/enroll", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized && !strings.HasPrefix(hdr, "Bearer ") {
			t.Fatalf("unexpected non-401 for header %q: %d", hdr, rr.Code)
		}
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for %q, got %d", hdr, rr.Code)
		}
		checks++
	}
	t.Logf("LINKNET_W4_CHECKS=%d", checks)
}
