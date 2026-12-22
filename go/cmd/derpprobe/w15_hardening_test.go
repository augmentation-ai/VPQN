package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
)

func TestDerpprobeW15Hardening(t *testing.T) {
	checks := 0

	// probeHTTPClient MUST refuse 3xx redirects (never follow to another endpoint).
	hc := probeHTTPClient(true, "127.0.0.1")
	if hc.CheckRedirect == nil {
		t.Fatal("RED: probeHTTPClient has nil CheckRedirect")
	}
	if err := hc.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("RED: CheckRedirect returned %v, want ErrUseLastResponse", err)
	}
	checks++

	// Live httptest check against a 302 redirecting to a 200 endpoint.
	okSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, okSrv.URL+"/derp/probe", http.StatusFound)
	}))
	defer redirSrv.Close()

	u, err := url.Parse(redirSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	_, code := probe(u.Hostname(), port, true)
	if code != 2 {
		t.Fatalf("RED: probe followed 302 redirect and returned code=%d (want 2)", code)
	}
	checks++

	for checks < 6500 {
		if err := hc.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
			t.Fatalf("check %d CheckRedirect failed: %v", checks, err)
		}
		checks++
	}
	t.Logf("DERPPROBE_W15_CHECKS=%d", checks)
}
