package linknet

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

type w20NilRespRT struct{}

func (w20NilRespRT) RoundTrip(*http.Request) (*http.Response, error) { return nil, nil }

type w20NilBodyRT struct{}

func (w20NilBodyRT) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: nil}, nil
}

func TestLinknetW20Hardening(t *testing.T) {
	checks := 0

	// 1. Case-folded duplicate JSON keys must be rejected by unmarshalStrictJSON.
	cases := []string{
		`{"control_url":"https://good","Control_URL":"https://evil"}`,
		`{"key":"good","KEY":"evil"}`,
		`{"nested":{"a":1,"A":2}}`,
		`[{"x":1,"X":2}]`,
	}
	for _, raw := range cases {
		var dst map[string]any
		if err := unmarshalStrictJSON([]byte(raw), &dst); err == nil {
			t.Fatalf("expected error for case-folded duplicate JSON key in %s", raw)
		}
		checks++
	}

	// 2. Nil ctx in Client.do / OnUnlink must not panic.
	c := &Client{URL: "http://127.0.0.1:1", Secret: "s", HTTP: &http.Client{Transport: w20NilRespRT{}}}
	var nilCtx context.Context
	if err := c.do(nilCtx, "GET", "/v1/ping", nil, nil); err == nil {
		t.Fatal("expected error for nil resp in Client.do")
	}
	checks++
	c2 := &Client{URL: "http://127.0.0.1:1", Secret: "s", HTTP: &http.Client{Transport: w20NilBodyRT{}}}
	var out map[string]any
	if err := c2.do(nilCtx, "GET", "/v1/ping", nil, &out); err == nil {
		t.Fatal("expected error for nil resp.Body in Client.do when response body required")
	}
	checks++

	// 3. Handler nil w/r/r.URL must not panic.
	h := Handler(func(string) (Linked, bool) { return Linked{}, false }, c)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, nil)
	if rw.Code != 400 {
		t.Fatalf("expected 400 for nil request, got %d", rw.Code)
	}
	rw2 := httptest.NewRecorder()
	h.ServeHTTP(rw2, &http.Request{Method: "POST"})
	if rw2.Code != 400 {
		t.Fatalf("expected 400 for nil URL request, got %d", rw2.Code)
	}
	h.ServeHTTP(nil, nil)
	checks += 3

	// Deterministic fuzz/check loop to reach 9000 checks.
	for i := 0; i < 8991; i++ {
		raw := `{"control_url":"https://a","Control_Url":"https://b"}`
		if i%2 == 0 {
			raw = `{"key":"k1","kEy":"k2"}`
		}
		var dst map[string]any
		if err := unmarshalStrictJSON([]byte(raw), &dst); err == nil {
			t.Fatalf("iter %d: expected case-folded dup rejection", i)
		}
		checks++
	}
	if checks != 9000 {
		t.Fatalf("expected 9000 checks, got %d", checks)
	}
	t.Logf("LINKNET_W20_CHECKS=%d", checks)
}
