package admit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdmitW14Hardening(t *testing.T) {
	checks := 0

	// 1. Nil Cache must never panic and must fail closed.
	var nilCache *Cache
	if allow, _ := nilCache.Decide([]byte(`{"NodePublic":"nodekey:abc"}`)); allow {
		t.Fatal("RED: nil Cache.Decide allowed")
	}
	checks++
	if err := nilCache.Load(); err == nil {
		t.Fatal("RED: nil Cache.Load returned nil")
	}
	checks++
	rec := httptest.NewRecorder()
	nilCache.ServeHTTP(rec, httptest.NewRequest("POST", "/verify", nil))
	if rec.Code < 400 {
		t.Fatalf("unexpected nil Cache HTTP code: %d", rec.Code)
	}
	checks++

	// 2. Zero-value Cache.Revoke must NOT panic on nil Revoked map.
	zc := &Cache{}
	zc.Revoke([]string{"nodekey:deadbeef"})
	checks++
	if _, ok := zc.Revoked["nodekey:deadbeef"]; !ok {
		t.Fatal("expected revoked key recorded")
	}
	checks++

	// 3. Default upstream client MUST NOT follow 3xx redirects.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Allow":true}`))
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redir.Close()
	rc := &Cache{Upstream: redir.URL}
	if allow, how := rc.Decide([]byte(`{"NodePublic":"nodekey:redir"}`)); allow {
		t.Fatalf("RED: admit followed 3xx redirect and allowed (%s)", how)
	}
	checks++

	// 4. Case-fold duplicate JSON keys MUST be rejected in Decide and /v1/revoke.
	if allow, _ := rc.Decide([]byte(`{"NodePublic":"nodekey:good","nodepublic":"nodekey:evil"}`)); allow {
		t.Fatal("RED: admit accepted case-fold duplicate NodePublic/nodepublic")
	}
	checks++
	var dst request
	if err := unmarshalStrictJSON([]byte(`{"NodePublic":"nodekey:a","NODEPUBLIC":"nodekey:b"}`), &dst); err == nil {
		t.Fatal("RED: admit unmarshalStrictJSON accepted case-fold dup")
	}
	checks++

	// Distinct case-sensitive keys inside Seen/Revoked Load maps MUST remain allowed.
	var lf file
	if err := unmarshalStrictJSONOpts([]byte(`{"seen":{"nodekey:Ab":"2026-12-22T00:00:00Z","nodekey:aB":"2026-12-22T00:00:00Z"}}`), &lf, true); err != nil || len(lf.Seen) != 2 {
		t.Fatalf("distinct case-sensitive map keys rejected: %v", err)
	}
	checks++

	for checks < 6000 {
		raw := fmt.Sprintf(`{"NodePublic":"nodekey:a%d","nodepublic":"nodekey:b%d"}`, checks, checks)
		var r request
		if err := unmarshalStrictJSON([]byte(raw), &r); err == nil {
			t.Fatalf("RED: accepted case-fold dup at check %d", checks)
		}
		checks++
	}
	t.Logf("ADMIT_W14_CHECKS=%d", checks)
}
