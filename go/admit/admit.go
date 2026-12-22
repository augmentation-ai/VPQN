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
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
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

func unmarshalStrictJSON(raw []byte, dst any) error {
	return unmarshalStrictJSONOpts(raw, dst, false)
}

func unmarshalStrictJSONOpts(raw []byte, dst any, allowMapCase bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := scanNoDupKeys(dec, tok, allowMapCase, false, 0); err != nil {
		return err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return json.Unmarshal(raw, dst)
}

const maxJSONDepth = 64

func scanNoDupKeys(dec *json.Decoder, tok json.Token, allowMapCase, isKeyMap bool, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds maximum %d", maxJSONDepth)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := kt.(string)
			if !ok {
				return errors.New("expected string JSON key")
			}
			if _, dup := seen[k]; dup {
				return fmt.Errorf("duplicate JSON key %q", k)
			}
			seen[k] = struct{}{}
			if !isKeyMap {
				lk := strings.ToLower(k)
				if _, dup := seenFold[lk]; dup {
					return fmt.Errorf("duplicate JSON key (case-folded) %q", k)
				}
				seenFold[lk] = struct{}{}
			}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			childMap := allowMapCase && depth == 0 && (strings.EqualFold(k, "seen") || strings.EqualFold(k, "revoked"))
			if err := scanNoDupKeys(dec, vt, allowMapCase, childMap, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanNoDupKeys(dec, vt, allowMapCase, false, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

func isValidNodeKey(k string) bool {
	if !strings.HasPrefix(k, "nodekey:") || len(k) <= len("nodekey:") {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x20 || k[i] == 0x7f {
			return false
		}
	}
	return true
}

// Load reads the persisted cache, refusing symlinks and non-regular files.
func (c *Cache) Load() error {
	if c == nil {
		return errors.New("admit: cache not initialized")
	}
	if strings.TrimSpace(c.StatePath) == "" {
		c.mu.Lock()
		c.Seen, c.Revoked = map[string]time.Time{}, map[string]time.Time{}
		c.mu.Unlock()
		return nil
	}
	if strings.TrimSpace(c.StatePath) != c.StatePath || len(c.StatePath) > 4096 {
		return errors.New("admit: invalid state path")
	}
	for i := 0; i < len(c.StatePath); i++ {
		if c.StatePath[i] < 0x20 || c.StatePath[i] == 0x7f {
			return errors.New("admit: state path contains control character")
		}
	}
	fp, err := os.OpenFile(c.StatePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		c.mu.Lock()
		c.Seen, c.Revoked = map[string]time.Time{}, map[string]time.Time{}
		c.mu.Unlock()
		return nil
	}
	if err != nil {
		return err
	}
	defer fp.Close()
	fi, err := fp.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return os.ErrInvalid
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return errors.New("admit: hardlinked state file refused")
	}
	const maxStateBytes = 16 << 20
	if fi.Size() > maxStateBytes {
		return errors.New("admit: state file exceeds 16 MiB limit")
	}
	b, err := io.ReadAll(io.LimitReader(fp, maxStateBytes+1))
	if err != nil {
		return err
	}
	if len(b) > maxStateBytes {
		return errors.New("admit: state file exceeds 16 MiB limit")
	}
	var f file
	if err := unmarshalStrictJSONOpts(b, &f, true); err != nil {
		return err
	}
	seen := map[string]time.Time{}
	revoked := map[string]time.Time{}
	if f.Seen != nil {
		for k := range f.Seen {
			if !isValidNodeKey(k) {
				return fmt.Errorf("admit: invalid seen node key %q", k)
			}
		}
		seen = f.Seen
	}
	if f.Revoked != nil {
		for k := range f.Revoked {
			if !isValidNodeKey(k) {
				return fmt.Errorf("admit: invalid revoked node key %q", k)
			}
		}
		revoked = f.Revoked
	}
	c.mu.Lock()
	c.Seen, c.Revoked = seen, revoked
	c.mu.Unlock()
	return nil
}

func (c *Cache) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Cache) ttl() time.Duration {
	if c != nil && c.TTL > 0 {
		return c.TTL
	}
	return 7 * 24 * time.Hour
}

// persist must be called with c.mu held.
func (c *Cache) persist() {
	if c == nil || strings.TrimSpace(c.StatePath) == "" {
		return
	}
	for i := 0; i < len(c.StatePath); i++ {
		if c.StatePath[i] < 0x20 || c.StatePath[i] == 0x7f {
			log.Printf("admit: save: state path contains control character")
			return
		}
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
	dir := filepath.Dir(c.StatePath)
	tmp, err := os.CreateTemp(dir, ".admit-*.tmp")
	if err != nil {
		log.Printf("admit: save: %v", err)
		return
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		log.Printf("admit: save: %v", err)
		return
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		log.Printf("admit: save: %v", err)
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		log.Printf("admit: save: %v", err)
		return
	}
	if err := tmp.Close(); err != nil {
		log.Printf("admit: save: %v", err)
		return
	}
	if err := os.Rename(tmpName, c.StatePath); err != nil {
		log.Printf("admit: save: %v", err)
		return
	}
	cleanup = false
}

// Decide answers one admission question.
func (c *Cache) Decide(body []byte) (allow bool, how string) {
	if c == nil || len(body) == 0 || len(body) > 4096 {
		return false, "bad-request"
	}
	var req request
	if err := unmarshalStrictJSON(body, &req); err != nil || !isValidNodeKey(req.NodePublic) {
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
			if c.Seen == nil {
				c.Seen = map[string]time.Time{}
			}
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
	now := c.now()
	if t, ok := c.Seen[k]; ok && !t.After(now) && now.Sub(t) <= c.ttl() {
		return true, "outage-cached"
	}
	return false, "outage-unknown"
}

func isSafeUpstreamURL(raw string) bool {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.User != nil || u.Fragment != "" {
		return false
	}
	return true
}

func (c *Cache) ask(body []byte) (bool, error) {
	if c == nil {
		return false, errors.New("admit: cache not initialized")
	}
	if strings.TrimSpace(c.Upstream) == "" {
		return false, errors.New("admit: upstream URL not configured")
	}
	for i := 0; i < len(c.Upstream); i++ {
		if c.Upstream[i] < 0x20 || c.Upstream[i] == 0x7f {
			return false, errors.New("admit: upstream URL contains control character")
		}
	}
	if !isSafeUpstreamURL(c.Upstream) {
		return false, errors.New("admit: invalid upstream URL")
	}
	cl := c.Client
	if cl == nil {
		cl = &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := cl.Post(c.Upstream, "application/json", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	if resp == nil || resp.Body == nil {
		return false, errors.New("admit: empty upstream response")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false, &statusErr{resp.StatusCode}
	}
	const maxUpstreamBytes = 4096
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBytes+1))
	if err != nil {
		return false, err
	}
	if len(raw) > maxUpstreamBytes {
		return false, errors.New("admit: upstream response exceeds 4096 byte limit")
	}
	var r struct{ Allow bool }
	if err := unmarshalStrictJSON(raw, &r); err != nil {
		return false, err
	}
	return r.Allow, nil
}

type statusErr struct{ code int }

func (e *statusErr) Error() string { return "upstream HTTP " + http.StatusText(e.code) }

// Revoke refuses these keys from now on, even during an outage.
func (c *Cache) Revoke(keys []string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Revoked == nil {
		c.Revoked = map[string]time.Time{}
	}
	for _, k := range keys {
		if !isValidNodeKey(k) {
			continue
		}
		delete(c.Seen, k)
		c.Revoked[k] = c.now()
	}
	c.persist()
}

func (c *Cache) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if w == nil {
		return
	}
	if c == nil {
		w.WriteHeader(503)
		return
	}
	if r == nil || r.URL == nil {
		w.WriteHeader(400)
		return
	}
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	if r.URL.Path == "/v1/revoke" {
		got, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		secretBad := strings.TrimSpace(c.Secret) == ""
		for i := 0; !secretBad && i < len(c.Secret); i++ {
			if c.Secret[i] < 0x20 || c.Secret[i] == 0x7f {
				secretBad = true
			}
		}
		if !hasBearer || secretBad || subtle.ConstantTimeCompare([]byte(got), []byte(c.Secret)) != 1 {
			w.WriteHeader(401)
			return
		}
		if r.Body == nil {
			w.WriteHeader(400)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			w.WriteHeader(400)
			return
		}
		var req struct {
			NodeKeys []string `json:"node_keys"`
		}
		if err := unmarshalStrictJSON(raw, &req); err != nil {
			w.WriteHeader(400)
			return
		}
		if len(req.NodeKeys) > 10000 {
			w.WriteHeader(400)
			return
		}
		for _, k := range req.NodeKeys {
			if !isValidNodeKey(k) {
				w.WriteHeader(400)
				return
			}
		}
		c.Revoke(req.NodeKeys)
		log.Printf("admit: revoked %d node keys", len(req.NodeKeys))
		json.NewEncoder(w).Encode(map[string]int{"revoked": len(req.NodeKeys)})
		return
	}
	if r.Body == nil {
		w.WriteHeader(400)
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
	if len(k) <= 16 {
		return k
	}
	cut := 16
	for cut > 0 && !utf8.RuneStart(k[cut]) {
		cut--
	}
	return k[:cut] + "..."
}
