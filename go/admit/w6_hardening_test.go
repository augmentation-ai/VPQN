package admit

import (
	"bytes"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestW6_VPQN_W6_01_BearerCutPrefixStrictUpstreamAndRevokeKeys(t *testing.T) {
	secret := "admit-w6-secret-0123456789"
	// 1. Upstream returning duplicate JSON keys or trailing garbage must fail closed.
	badUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Allow":false,"Allow":true}`))
	}))
	defer badUpstream.Close()

	c := &Cache{Upstream: badUpstream.URL, Secret: secret, TTL: time.Hour, Seen: map[string]time.Time{}, Revoked: map[string]time.Time{}}
	if allow, how := c.Decide([]byte(`{"NodePublic":"nodekey:abc"}`)); allow || how == "upstream-allow" {
		t.Fatalf("Decide accepted duplicate-key upstream Allow: allow=%v how=%s", allow, how)
	}

	// 2. Trailing garbage from upstream must fail closed.
	trailUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Allow":true} garbage`))
	}))
	defer trailUpstream.Close()
	c.Upstream = trailUpstream.URL
	if allow, how := c.Decide([]byte(`{"NodePublic":"nodekey:def"}`)); allow || how == "upstream-allow" {
		t.Fatalf("Decide accepted trailing-garbage upstream Allow: allow=%v how=%s", allow, how)
	}

	// 3. Authorization without exact "Bearer " prefix must return 401.
	for _, hdr := range []string{"", secret, "bearer " + secret, "Basic " + secret, "Bearer\t" + secret, "Bearer "} {
		req := httptest.NewRequest("POST", "/v1/revoke", strings.NewReader(`{"node_keys":["nodekey:abc"]}`))
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rr := httptest.NewRecorder()
		c.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("/v1/revoke accepted bad Authorization header %q: code=%d", hdr, rr.Code)
		}
	}

	// 4. Invalid node keys in /v1/revoke must return 400 and not pollute c.Revoked.
	for _, body := range []string{
		`{"node_keys":[""]}`,
		`{"node_keys":["not-a-key"]}`,
		`{"node_keys":["nodekey:bad\nkey"]}`,
		`{"node_keys":["nodekey:"]}`,
	} {
		req := httptest.NewRequest("POST", "/v1/revoke", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		rr := httptest.NewRecorder()
		c.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("/v1/revoke accepted invalid node key body %s: code=%d", body, rr.Code)
		}
	}
	if len(c.Revoked) != 0 {
		t.Fatalf("c.Revoked polluted by rejected /v1/revoke requests: %v", c.Revoked)
	}
}

func TestW6_FuzzAdmitAuthAndKeys(t *testing.T) {
	secret := "fuzz-admit-secret-9876543210"
	c := &Cache{Upstream: "http://127.0.0.1:1/unreachable", Secret: secret, TTL: time.Minute, Seen: map[string]time.Time{}, Revoked: map[string]time.Time{}}
	rng := mrand.New(mrand.NewSource(2026122261))
	badPrefixes := []string{"", "bearer ", "Token ", "Basic ", "Bearer\t", "Bearer  "}
	checks := 0
	for i := 0; i < 1500; i++ {
		switch i % 3 {
		case 0:
			p := badPrefixes[rng.Intn(len(badPrefixes))]
			req := httptest.NewRequest("POST", "/v1/revoke", strings.NewReader(`{"node_keys":["nodekey:x"]}`))
			req.Header.Set("Authorization", p+secret)
			rr := httptest.NewRecorder()
			c.ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("bad auth prefix %q returned %d", p, rr.Code)
			}
		case 1:
			if isValidNodeKey("nodekey:" + string(rune(rng.Intn(32)))) {
				t.Fatalf("isValidNodeKey accepted control char")
			}
		case 2:
			if allow, _ := c.Decide([]byte(`{"NodePublic":"nodekey:ok","NodePublic":"nodekey:ok"}`)); allow {
				t.Fatalf("Decide accepted duplicate JSON keys")
			}
		}
		checks++
	}
	t.Logf("ADMIT_W6_CHECKS=%d", checks)
}
