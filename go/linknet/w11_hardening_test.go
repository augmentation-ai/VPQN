package linknet

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestW11HardeningLinknet(t *testing.T) {
	checks := 0

	// Nil Client & nil Lookup must fail closed without panicking.
	hNil := Handler(nil, nil)
	rw := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/net/enroll", nil)
	req.Header.Set("Authorization", "Bearer "+"valid-tok")
	hNil.ServeHTTP(rw, req)
	if rw.Code != 401 {
		t.Fatalf("nil lookup expected 401, got %d", rw.Code)
	}
	checks++

	hNilC := Handler(func(tok string) (Linked, bool) { return Linked{Account: "a", DeviceID: "d"}, true }, nil)
	rw2 := httptest.NewRecorder()
	hNilC.ServeHTTP(rw2, req)
	if rw2.Code != 503 {
		t.Fatalf("nil client expected 503, got %d", rw2.Code)
	}
	checks++

	// Blank/whitespace/control-char Bearer token must be refused with 401.
	called := false
	hBadTok := Handler(func(tok string) (Linked, bool) {
		called = true
		return Linked{Account: "a", DeviceID: "d"}, true
	}, &Client{URL: "http://127.0.0.1:1", Secret: "s"})
	for _, hdr := range []string{"Bearer ", "Bearer    ", "Bearer " + "tok ", "Bearer " + " tok", "Bearer " + "tok\x00", "Bearer " + "tok\x1b", "Bearer " + "tok\x7f"} {
		r := httptest.NewRequest("POST", "/net/enroll", nil)
		r.Header.Set("Authorization", hdr)
		w := httptest.NewRecorder()
		hBadTok.ServeHTTP(w, r)
		if w.Code != 401 || called {
			t.Fatalf("hdr=%q expected 401 without lookup, got code=%d called=%v", hdr, w.Code, called)
		}
		checks++
	}

	// Empty Secret or empty URL must fail closed before HTTP request.
	cNoSec := &Client{URL: "http://127.0.0.1:1", Secret: ""}
	if err := cNoSec.OnUnlink(context.Background(), "dev-1"); err == nil {
		t.Fatal("empty secret accepted")
	}
	checks++
	cNoURL := &Client{URL: "", Secret: "sec"}
	if err := cNoURL.OnUnlink(context.Background(), "dev-1"); err == nil {
		t.Fatal("empty URL accepted")
	}
	checks++

	// Default HTTP client must NOT follow redirects leaking Authorization header.
	var leaked string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization")
		w.WriteHeader(200)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redir.Close()
	cRedir := &Client{URL: redir.URL, Secret: "link-fix-" + strings.Repeat("k", 8)}
	err := cRedir.do(context.Background(), "POST", "/v1/enroll", map[string]string{"a": "b"}, nil)
	if err == nil || leaked != "" {
		t.Fatalf("redirect leaked auth=%q err=%v", leaked, err)
	}
	checks++

	// Oversized response body (> 64 KiB) must fail closed rather than silently truncate.
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"x":"` + strings.Repeat("a", 70<<10) + `"}`))
	}))
	defer big.Close()
	cBig := &Client{URL: big.URL, Secret: "sec"}
	var out map[string]any
	if err := cBig.do(context.Background(), "GET", "/v1/big", nil, &out); err == nil {
		t.Fatal("oversized body accepted")
	}
	checks++

	// Deterministic fuzz over OnUnlink deviceID & unmarshalStrictJSON.
	rng := rand.New(rand.NewSource(11003))
	cValid := &Client{URL: "http://127.0.0.1:1", Secret: "sec"}
	for i := 0; i < 2987; i++ {
		if i%2 == 0 {
			bad := fmt.Sprintf("dev%d/../x", i)
			if i%4 == 0 {
				bad = fmt.Sprintf("dev%d\x00x", i)
			}
			if err := cValid.OnUnlink(context.Background(), bad); err == nil {
				t.Fatalf("OnUnlink accepted bad id %q", bad)
			}
		} else {
			raw := []byte(fmt.Sprintf(`{"k":%d}`, rng.Intn(10000)))
			var m map[string]any
			if err := unmarshalStrictJSON(raw, &m); err != nil {
				t.Fatalf("valid JSON rejected: %v", err)
			}
		}
		checks++
	}
	t.Logf("LINKNET_W11_CHECKS=%d", checks)
}
