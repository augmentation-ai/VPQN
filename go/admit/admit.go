// Package admit is vpqn-admit (DESIGN.md "Relay admission"): the admission cache that
// sits between a relay (derper -verify-client-url) and the coordination
// server's /verify. It always asks the coordination server first, so a
// revocation there takes effect at once. Only when the coordination server
// cannot be reached does it answer from memory: node keys admitted within
// TTL stay admitted, unknown keys are refused (fail-closed for strangers),
// and keys revoked through /v1/revoke are refused. It stores node public
// keys and times only.
package admit

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type Cache struct {
	Upstream  string        // coordination server /verify URL
	TTL       time.Duration // how long an admitted key is remembered (default 7 days)
	StatePath string        // persisted cache (0600); "" = memory only
	Secret    string        // bearer for /v1/revoke
	Client    *http.Client  // upstream client (default 3 s timeout)
	Now       func() time.Time

	mu      sync.Mutex
	Seen    map[string]time.Time
	Revoked map[string]time.Time
}

// file is the on-disk form: node keys and times only.
type file struct {
	Seen    map[string]time.Time `json:"seen"`
	Revoked map[string]time.Time `json:"revoked"`
}

type request struct {
	NodePublic string
	Source     string
}

// Load reads the persisted cache.
func (c *Cache) Load() error {
	c.Seen, c.Revoked = map[string]time.Time{}, map[string]time.Time{}
	if c.StatePath == "" {
		return nil
	}
	b, err := os.ReadFile(c.StatePath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	if f.Seen != nil {
		c.Seen = f.Seen
	}
	if f.Revoked != nil {
		c.Revoked = f.Revoked
	}
	return nil
}

func (c *Cache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Cache) ttl() time.Duration {
	if c.TTL > 0 {
		return c.TTL
	}
	return 7 * 24 * time.Hour
}

// persist must be called with c.mu held.
func (c *Cache) persist() {
	if c.StatePath == "" {
		return
	}
	now := c.now()
	for k, t := range c.Seen {
		if now.Sub(t) > c.ttl() {
			delete(c.Seen, k)
		}
	}
	for k, t := range c.Revoked {
		if now.Sub(t) > c.ttl() {
			delete(c.Revoked, k)
		}
	}
	b, err := json.Marshal(file{Seen: c.Seen, Revoked: c.Revoked})
	if err != nil {
		log.Printf("admit: save: %v", err)
		return
	}
	tmp := c.StatePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		os.Rename(tmp, c.StatePath)
	} else {
		log.Printf("admit: save: %v", err)
	}
}

// Decide answers one admission question.
func (c *Cache) Decide(body []byte) (allow bool, how string) {
	var req request
	if err := json.Unmarshal(body, &req); err != nil || !strings.HasPrefix(req.NodePublic, "nodekey:") {
		return false, "bad-request"
	}
	k := req.NodePublic
	asked := c.now()
	up, err := c.ask(body)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		// A revoke that landed while we were asking wins over an answer that
		// may predate it; the next question asks the server again anyway.
		if t, ok := c.Revoked[k]; ok && !t.Before(asked) {
			return false, "revoked-during-ask"
		}
		if up {
			c.Seen[k] = c.now()
			delete(c.Revoked, k) // the coordination server is the authority
		} else {
			delete(c.Seen, k)
		}
		c.persist()
		if up {
			return true, "upstream-allow"
		}
		return false, "upstream-deny"
	}
	if _, bad := c.Revoked[k]; bad {
		return false, "outage-revoked"
	}
	if t, ok := c.Seen[k]; ok && c.now().Sub(t) <= c.ttl() {
		return true, "outage-cached"
	}
	return false, "outage-unknown"
}

func (c *Cache) ask(body []byte) (bool, error) {
	cl := c.Client
	if cl == nil {
		cl = &http.Client{Timeout: 3 * time.Second}
	}
	resp, err := cl.Post(c.Upstream, "application/json", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false, &statusErr{resp.StatusCode}
	}
	var r struct{ Allow bool }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&r); err != nil {
		return false, err
	}
	return r.Allow, nil
}

type statusErr struct{ code int }

func (e *statusErr) Error() string { return "upstream HTTP " + http.StatusText(e.code) }

// Revoke refuses these keys from now on, even during an outage.
func (c *Cache) Revoke(keys []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range keys {
		delete(c.Seen, k)
		c.Revoked[k] = c.now()
	}
	c.persist()
}

func (c *Cache) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	if r.URL.Path == "/v1/revoke" {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if c.Secret == "" || subtle.ConstantTimeCompare([]byte(got), []byte(c.Secret)) != 1 {
			w.WriteHeader(401)
			return
		}
		var req struct {
			NodeKeys []string `json:"node_keys"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			w.WriteHeader(400)
			return
		}
		c.Revoke(req.NodeKeys)
		log.Printf("admit: revoked %d node keys", len(req.NodeKeys))
		json.NewEncoder(w).Encode(map[string]int{"revoked": len(req.NodeKeys)})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		w.WriteHeader(400)
		return
	}
	allow, how := c.Decide(body)
	var req request
	json.Unmarshal(body, &req)
	log.Printf("admit: %s %s allow=%v", how, short(req.NodePublic), allow)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"Allow": allow})
}

func short(k string) string {
	if len(k) > 16 {
		return k[:16] + "…"
	}
	return k
}
