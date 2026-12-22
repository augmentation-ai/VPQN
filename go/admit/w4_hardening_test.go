package admit

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestW4_VPQN_W4_01_StrictJSONAndEmptyNodeKey(t *testing.T) {
	c := &Cache{Upstream: "http://127.0.0.1:1/unreachable", Secret: "admit-fix-" + strings.Repeat("b", 10)}
	c.Seen = map[string]time.Time{"nodekey:good": time.Now()}
	c.Revoked = map[string]time.Time{}

	// 1. Duplicate JSON key in Decide must be rejected.
	if allow, how := c.Decide([]byte(`{"NodePublic":"nodekey:good","NodePublic":"nodekey:evil"}`)); allow || how != "bad-request" {
		t.Fatalf("Decide accepted duplicate JSON key: allow=%v how=%q", allow, how)
	}
	// 2. Trailing JSON tokens in Decide must be rejected.
	if allow, how := c.Decide([]byte(`{"NodePublic":"nodekey:good"}{"extra":1}`)); allow || how != "bad-request" {
		t.Fatalf("Decide accepted trailing JSON token: allow=%v how=%q", allow, how)
	}
	// 3. Bare "nodekey:" (empty key body) must be rejected.
	if allow, how := c.Decide([]byte(`{"NodePublic":"nodekey:"}`)); allow || how != "bad-request" {
		t.Fatalf("Decide accepted empty nodekey prefix: allow=%v how=%q", allow, how)
	}
	// 4. Duplicate JSON key in Load() must be rejected.
	p := filepath.Join(t.TempDir(), "admit.json")
	if err := os.WriteFile(p, []byte(`{"seen":{},"seen":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c2 := &Cache{StatePath: p}
	if err := c2.Load(); err == nil {
		t.Fatalf("Load accepted duplicate JSON keys in cache file")
	}
	// 5. /v1/revoke with duplicate JSON key must return 400.
	req := httptest.NewRequest("POST", "/v1/revoke", strings.NewReader(`{"node_keys":["nodekey:a"],"node_keys":["nodekey:b"]}`))
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	rr := httptest.NewRecorder()
	c.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("/v1/revoke accepted duplicate JSON keys: code=%d", rr.Code)
	}
}

func TestW4_FuzzAdmitW4Property(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122221))
	checks := 0
	const total = 1000
	now := time.Unix(1_700_000_000, 0)
	c := &Cache{
		Upstream: "http://127.0.0.1:1/unreachable",
		TTL:      time.Hour,
		Now:      func() time.Time { return now },
		Seen:     map[string]time.Time{"nodekey:cached": now},
		Revoked:  map[string]time.Time{},
	}
	bodies := []string{
		`{"NodePublic":"nodekey:cached"}`,
		`{"NodePublic":"nodekey:unknown"}`,
		`{"NodePublic":"nodekey:"}`,
		`{"NodePublic":"nodekey:a\x00b"}`,
		`{"NodePublic":"nodekey:cached","NodePublic":"nodekey:other"}`,
		`{"NodePublic":"nodekey:cached"} trailing`,
		`{"NodePublic":"plain"}`,
		`{bad`,
	}
	for i := 0; i < total; i++ {
		raw := bodies[rng.Intn(len(bodies))]
		if rng.Intn(5) == 0 {
			raw = fmt.Sprintf(`{"NodePublic":"nodekey:k%d"}`, rng.Intn(50))
		}
		allow, _ := c.Decide([]byte(raw))
		if allow && raw != `{"NodePublic":"nodekey:cached"}` {
			t.Fatalf("unexpected allow on %q", raw)
		}
		checks++
	}
	t.Logf("ADMIT_W4_CHECKS=%d", checks)
}
