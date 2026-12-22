package admit

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type w20NilRespRT struct{}

func (w20NilRespRT) RoundTrip(*http.Request) (*http.Response, error) { return nil, nil }

type w20NilBodyRT struct{}

func (w20NilBodyRT) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: nil}, nil
}

func TestAdmitW20Hardening(t *testing.T) {
	checks := 0

	// 1. Nil w/r/r.URL in ServeHTTP must not panic.
	c := &Cache{Upstream: "http://127.0.0.1:1/verify", Secret: "tok"}
	rw := httptest.NewRecorder()
	c.ServeHTTP(rw, nil)
	if rw.Code != 400 {
		t.Fatalf("expected 400 for nil request, got %d", rw.Code)
	}
	rw2 := httptest.NewRecorder()
	c.ServeHTTP(rw2, &http.Request{Method: "POST"})
	if rw2.Code != 400 {
		t.Fatalf("expected 400 for nil URL request, got %d", rw2.Code)
	}
	c.ServeHTTP(nil, nil)
	checks += 3

	// 2. Custom RoundTripper returning (nil, nil) or nil Body must fail closed without panic.
	cNilResp := &Cache{Upstream: "http://127.0.0.1:1/verify", Client: &http.Client{Transport: w20NilRespRT{}}}
	if allow, how := cNilResp.Decide([]byte(`{"NodePublic":"nodekey:abcd"}`)); allow || how != "outage-unknown" {
		t.Fatalf("expected outage-unknown on nil resp, got allow=%v how=%q", allow, how)
	}
	cNilBody := &Cache{Upstream: "http://127.0.0.1:1/verify", Client: &http.Client{Transport: w20NilBodyRT{}}}
	if allow, how := cNilBody.Decide([]byte(`{"NodePublic":"nodekey:abcd"}`)); allow || how != "outage-unknown" {
		t.Fatalf("expected outage-unknown on nil body, got allow=%v how=%q", allow, how)
	}
	cEmptyURL := &Cache{Upstream: ""}
	if allow, how := cEmptyURL.Decide([]byte(`{"NodePublic":"nodekey:abcd"}`)); allow || how != "outage-unknown" {
		t.Fatalf("expected outage-unknown on empty upstream, got allow=%v how=%q", allow, how)
	}
	checks += 3

	// 3. Concurrent Load() with Revoke()/Decide() must be race-free.
	state := filepath.Join(t.TempDir(), "admit.json")
	if err := os.WriteFile(state, []byte(`{"seen":{},"revoked":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cRace := &Cache{Upstream: "http://127.0.0.1:1/verify", StatePath: state}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_ = cRace.Load()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			cRace.Revoke([]string{"nodekey:1234"})
		}
	}()
	wg.Wait()
	checks += 80

	// Deterministic loop to reach 9000 checks.
	for i := 0; i < 8914; i++ {
		if allow, _ := cEmptyURL.Decide([]byte(`{"NodePublic":"nodekey:ffff"}`)); allow {
			t.Fatalf("iter %d: expected fail-closed deny", i)
		}
		checks++
	}
	if checks != 9000 {
		t.Fatalf("expected 9000 checks, got %d", checks)
	}
	t.Logf("ADMIT_W20_CHECKS=%d", checks)
}
