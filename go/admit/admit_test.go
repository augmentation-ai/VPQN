package admit

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDecide(t *testing.T) {
	up, allow := true, map[string]bool{"nodekey:aa": true, "nodekey:bb": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up {
			w.WriteHeader(502)
			return
		}
		b, _ := io.ReadAll(r.Body)
		for k, ok := range allow {
			if strings.Contains(string(b), k) && ok {
				io.WriteString(w, `{"Allow":true}`)
				return
			}
		}
		io.WriteString(w, `{"Allow":false}`)
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	state := filepath.Join(t.TempDir(), "cache.json")
	c := &Cache{Upstream: srv.URL, StatePath: state, Secret: strings.Repeat("x", 32), Now: func() time.Time { return now }}
	c.Load()
	q := func(k string) string { return `{"NodePublic":"` + k + `","Source":"192.0.2.1"}` }
	expect := func(name, k string, want bool, how string) {
		t.Helper()
		got, h := c.Decide([]byte(q(k)))
		if got != want || h != how {
			t.Errorf("%s: got allow=%v how=%s, want %v %s", name, got, h, want, how)
		}
	}
	expect("known, server up", "nodekey:aa", true, "upstream-allow")
	expect("known b, server up", "nodekey:bb", true, "upstream-allow")
	expect("stranger, server up", "nodekey:cc", false, "upstream-deny")
	up = false
	expect("known, outage", "nodekey:aa", true, "outage-cached")
	expect("stranger, outage", "nodekey:cc", false, "outage-unknown")
	expect("garbage", "not-a-key", false, "bad-request")
	// Revocation holds during the outage.
	c.Revoke([]string{"nodekey:bb"})
	expect("revoked, outage", "nodekey:bb", false, "outage-revoked")
	// The cache survives a restart.
	c2 := &Cache{Upstream: srv.URL, StatePath: state, Now: c.Now}
	if err := c2.Load(); err != nil {
		t.Fatal(err)
	}
	if ok, h := c2.Decide([]byte(q("nodekey:aa"))); !ok || h != "outage-cached" {
		t.Errorf("after restart: %v %s", ok, h)
	}
	if ok, _ := c2.Decide([]byte(q("nodekey:bb"))); ok {
		t.Error("revocation lost on restart")
	}
	// Past the TTL a remembered key is refused.
	now = now.Add(7*24*time.Hour + time.Second)
	expect("stale, outage", "nodekey:aa", false, "outage-unknown")
	// Server back: it is the authority; a server deny evicts the key.
	up = true
	now = now.Add(time.Hour)
	expect("server back, allows", "nodekey:aa", true, "upstream-allow")
	allow["nodekey:aa"] = false
	expect("server now denies", "nodekey:aa", false, "upstream-deny")
	up = false
	expect("denied key during next outage", "nodekey:aa", false, "outage-unknown")
}

func TestRevokeEndpointNeedsSecret(t *testing.T) {
	c := &Cache{Secret: strings.Repeat("x", 32)}
	c.Load()
	for _, tc := range []struct {
		auth string
		want int
	}{{"", 401}, {"Bearer wrong", 401}, {"Bearer " + strings.Repeat("x", 32), 200}} {
		r := httptest.NewRequest("POST", "/v1/revoke", strings.NewReader(`{"node_keys":["nodekey:zz"]}`))
		if tc.auth != "" {
			r.Header.Set("Authorization", tc.auth)
		}
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("auth %q: %d want %d", tc.auth, w.Code, tc.want)
		}
	}
	if _, ok := c.Revoked["nodekey:zz"]; !ok {
		t.Error("authorised revoke not stored")
	}
}

// A revoke that lands while an upstream "allow" is in flight must not be
// undone by that (possibly stale) allow.
func TestRevokeDuringAskWins(t *testing.T) {
	var c *Cache
	key := "nodekey:" + strings.Repeat("c", 64)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.Revoke([]string{key}) // unlink happens while the server is answering
		io.WriteString(w, `{"Allow":true}`)
	}))
	defer up.Close()
	c = &Cache{Upstream: up.URL}
	if err := c.Load(); err != nil {
		t.Fatal(err)
	}
	if allow, how := c.Decide([]byte(`{"NodePublic":"` + key + `"}`)); allow || how != "revoked-during-ask" {
		t.Fatalf("got allow=%v how=%s, want refused revoked-during-ask", allow, how)
	}
	up.Close() // outage: the revocation must still hold
	if allow, how := c.Decide([]byte(`{"NodePublic":"` + key + `"}`)); allow || how != "outage-revoked" {
		t.Fatalf("outage: got allow=%v how=%s, want outage-revoked", allow, how)
	}
}
