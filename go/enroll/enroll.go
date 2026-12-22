// Package enroll is vpqn-enroll: the one place that creates and deletes
// network nodes. Callers are trusted services (the link server, an admin service),
// authenticated with a shared service secret. It never talks to end users.
package enroll

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Headscale is the part of the coordination server enroll needs.
type Headscale interface {
	EnsureUser(ctx context.Context, name string) (uint64, error)
	CreateKey(ctx context.Context, userID uint64, ttl time.Duration) (key string, keyID uint64, err error)
	ExpireKey(ctx context.Context, id uint64) error
	Nodes(ctx context.Context) ([]Node, error)
	DeleteNode(ctx context.Context, id uint64) error
}

// Node is what enroll needs to know about a registered node.
type Node struct {
	ID       uint64
	KeyID    uint64 // pre-auth key it joined with
	NodeKey  string // nodekey:... (for relay revocation)
	Name     string
	UserName string
}

// Device is one linked device and the keys it has enrolled with.
type Device struct {
	Account string   `json:"account"`
	Name    string   `json:"name"`
	KeyIDs  []uint64 `json:"key_ids"`
}

// Server is the enroll HTTP service.
type Server struct {
	HS         Headscale
	ControlURL string
	Secret     string
	StatePath  string
	KeyTTL     time.Duration
	// Revoke, when set, tells the relays to drop these node keys at once.
	Revoke func(ctx context.Context, nodeKeys []string) error

	mu      sync.Mutex
	devices map[string]*Device
	recent  map[string][]time.Time // per-account enroll times, for the rate limit
}

var safe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,120}$`)

func unmarshalStrictJSON(raw []byte, dst any) error {
	return unmarshalStrictJSONOpts(raw, dst, false)
}

func unmarshalStrictJSONOpts(raw []byte, dst any, skipFoldRootMap bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := scanNoDupKeys(dec, tok, skipFoldRootMap, 0); err != nil {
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

func scanNoDupKeys(dec *json.Decoder, tok json.Token, skipFoldRootMap bool, depth int) error {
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
		skipFold := skipFoldRootMap && depth == 0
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
			if !skipFold {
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
			if err := scanNoDupKeys(dec, vt, false, depth+1); err != nil {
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
			if err := scanNoDupKeys(dec, vt, false, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

// Load reads saved device state, refusing symlinks and non-regular files.
func (s *Server) Load() error {
	if s == nil {
		return errors.New("enroll: server not initialized")
	}
	if strings.TrimSpace(s.StatePath) == "" {
		return errors.New("enroll: state path is empty")
	}
	for i := 0; i < len(s.StatePath); i++ {
		if s.StatePath[i] < 0x20 || s.StatePath[i] == 0x7f {
			return errors.New("enroll: state path contains control character")
		}
	}
	f, err := os.OpenFile(s.StatePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		s.mu.Lock()
		s.devices, s.recent = map[string]*Device{}, map[string][]time.Time{}
		s.mu.Unlock()
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return os.ErrInvalid
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return errors.New("enroll: hardlinked state file refused")
	}
	const maxStateBytes = 16 << 20
	if fi.Size() > maxStateBytes {
		return errors.New("enroll: state file exceeds 16 MiB limit")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return err
	}
	if len(b) > maxStateBytes {
		return errors.New("enroll: state file exceeds 16 MiB limit")
	}
	loaded := map[string]*Device{}
	if err := unmarshalStrictJSONOpts(b, &loaded, true); err != nil {
		return err
	}
	for id, d := range loaded {
		if d == nil {
			delete(loaded, id)
		}
	}
	s.mu.Lock()
	s.devices = loaded
	s.recent = map[string][]time.Time{}
	s.mu.Unlock()
	return nil
}

func (s *Server) save() error {
	if s == nil {
		return errors.New("enroll: server not initialized")
	}
	if strings.TrimSpace(s.StatePath) == "" {
		return errors.New("enroll: state path is empty")
	}
	for i := 0; i < len(s.StatePath); i++ {
		if s.StatePath[i] < 0x20 || s.StatePath[i] == 0x7f {
			return errors.New("enroll: state path contains control character")
		}
	}
	b, err := json.MarshalIndent(s.devices, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.StatePath), ".enroll-*.tmp")
	if err != nil {
		return err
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
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.StatePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *Server) authed(r *http.Request) bool {
	if s == nil || r == nil || strings.TrimSpace(s.Secret) == "" {
		return false
	}
	for i := 0; i < len(s.Secret); i++ {
		if s.Secret[i] < 0x20 || s.Secret[i] == 0x7f {
			return false
		}
	}
	got, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return hasBearer && subtle.ConstantTimeCompare([]byte(got), []byte(s.Secret)) == 1
}

func isSafeID(id string) bool {
	return id != "." && id != ".." && safe.MatchString(id)
}

func isSafeDeviceName(name string) bool {
	if len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	return true
}

func keyTTLMinutes(ttl time.Duration) int {
	mins := int(ttl.Minutes())
	if ttl%time.Minute > 0 {
		mins++
	}
	if mins < 1 {
		return 1
	}
	return mins
}

// EnrollRequest comes from a trusted service that already authenticated the device.
type EnrollRequest struct {
	Account    string `json:"account"`     // stable account id (e.g. the OIDC subject)
	DeviceID   string `json:"device_id"`   // the link's device id
	DeviceName string `json:"device_name"` // shown in Connected devices
}

// EnrollResponse is handed to the device, which joins and then drops the key.
type EnrollResponse struct {
	ControlURL string `json:"control_url"`
	Key        string `json:"key"`
	ExpiresIn  int    `json:"expires_in"`
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if w == nil {
		return
	}
	if s == nil {
		httpErr(w, 503, "unavailable", "Enroll service not initialized.")
		return
	}
	if r == nil || r.URL == nil {
		httpErr(w, 400, "bad_request", "Invalid request.")
		return
	}
	if !s.authed(r) {
		httpErr(w, 401, "unauthorized", "Service credential missing or wrong.")
		return
	}
	switch {
	case r.Method == "POST" && r.URL.Path == "/v1/enroll":
		if r.Body == nil {
			httpErr(w, 400, "bad_request", "Body must be JSON.")
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			httpErr(w, 400, "bad_request", "Body must be JSON.")
			return
		}
		var req EnrollRequest
		if err := unmarshalStrictJSON(raw, &req); err != nil {
			httpErr(w, 400, "bad_request", "Body must be JSON.")
			return
		}
		res, code, err := s.Enroll(r.Context(), req)
		if err != nil {
			httpErr(w, code, "enroll_failed", err.Error())
			return
		}
		json.NewEncoder(w).Encode(res)
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/v1/devices/"):
		devID := strings.TrimPrefix(r.URL.Path, "/v1/devices/")
		if !isSafeID(devID) {
			httpErr(w, 400, "bad_request", "Invalid device_id.")
			return
		}
		n, err := s.Remove(r.Context(), devID)
		if err != nil {
			httpErr(w, 500, "remove_failed", err.Error())
			return
		}
		json.NewEncoder(w).Encode(map[string]int{"nodes_deleted": n})
	default:
		httpErr(w, 404, "not_found", "No such route.")
	}
}

// Enroll issues a single-use key bound to the account's network user.
func isSafeControlURL(u string) bool {
	if u == "" || strings.TrimSpace(u) != u {
		return false
	}
	for i := 0; i < len(u); i++ {
		if u[i] < 0x20 || u[i] == 0x7f {
			return false
		}
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	return true
}

func (s *Server) Enroll(ctx context.Context, req EnrollRequest) (*EnrollResponse, int, error) {
	if s == nil || s.HS == nil {
		return nil, 503, errors.New("enroll: service not initialized")
	}
	if strings.TrimSpace(s.StatePath) == "" {
		return nil, 500, errors.New("enroll: state path is empty")
	}
	for i := 0; i < len(s.StatePath); i++ {
		if s.StatePath[i] < 0x20 || s.StatePath[i] == 0x7f {
			return nil, 500, errors.New("enroll: state path contains control character")
		}
	}
	if s.ControlURL != "" && !isSafeControlURL(s.ControlURL) {
		return nil, 500, errors.New("enroll: invalid coordinator URL")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !isSafeID(req.Account) || !isSafeID(req.DeviceID) {
		return nil, 400, errors.New("account and device_id must be 1-120 of A-Z a-z 0-9 . _ @ -")
	}
	if !isSafeDeviceName(req.DeviceName) {
		return nil, 400, errors.New("device_name must be <=128 printable bytes without control characters")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.devices == nil {
		s.devices = map[string]*Device{}
	}
	if s.recent == nil {
		s.recent = map[string][]time.Time{}
	}
	now := time.Now()
	for acct, ts := range s.recent {
		var pruned []time.Time
		for _, t := range ts {
			if now.Sub(t) < time.Minute {
				pruned = append(pruned, t)
			}
		}
		if len(pruned) == 0 {
			delete(s.recent, acct)
		} else {
			s.recent[acct] = pruned
		}
	}
	keep := s.recent[req.Account]
	if len(keep) >= 10 {
		return nil, 429, errors.New("too many enrolments for this account; try again in a minute")
	}
	s.recent[req.Account] = append(keep, now)
	if d, ok := s.devices[req.DeviceID]; ok && d != nil && d.Account != req.Account {
		return nil, 409, errors.New("device belongs to another account")
	}
	uid, err := s.HS.EnsureUser(ctx, req.Account)
	if err != nil {
		return nil, 502, fmt.Errorf("coordination server: %w", err)
	}
	if s.KeyTTL > 0 && s.KeyTTL < time.Second {
		return nil, 500, errors.New("enroll: KeyTTL must be at least 1s when set")
	}
	ttl := s.KeyTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	key, kid, err := s.HS.CreateKey(ctx, uid, ttl)
	if err != nil {
		return nil, 502, fmt.Errorf("coordination server: %w", err)
	}
	d, existed := s.devices[req.DeviceID]
	if existed && d == nil {
		existed = false
	}
	var prevName string
	var prevKeyIDs []uint64
	if !existed {
		d = &Device{Account: req.Account}
		s.devices[req.DeviceID] = d
	} else {
		prevName = d.Name
		prevKeyIDs = append([]uint64(nil), d.KeyIDs...)
	}
	d.Name = req.DeviceName
	d.KeyIDs = append(d.KeyIDs, kid)
	if err := s.save(); err != nil {
		if !existed {
			delete(s.devices, req.DeviceID)
		} else {
			d.Name = prevName
			d.KeyIDs = prevKeyIDs
		}
		return nil, 500, err
	}
	log.Printf("enroll: account=%s device=%s key_id=%d", req.Account, req.DeviceID, kid)
	return &EnrollResponse{ControlURL: s.ControlURL, Key: key, ExpiresIn: int(ttl.Seconds())}, 200, nil
}

// Remove deletes every node the device ever enrolled and tells the relays.
func (s *Server) Remove(ctx context.Context, deviceID string) (int, error) {
	if !isSafeID(deviceID) {
		return 0, errors.New("enroll: invalid device_id")
	}
	if s == nil || s.HS == nil {
		return 0, errors.New("enroll: service not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceID]
	if !ok || d == nil {
		delete(s.devices, deviceID)
		return 0, nil
	}
	keyIDs := map[uint64]bool{}
	for _, k := range d.KeyIDs {
		keyIDs[k] = true
	}
	nodes, err := s.HS.Nodes(ctx)
	if err != nil {
		return 0, err
	}
	var gone []string
	n := 0
	for _, nd := range nodes {
		if keyIDs[nd.KeyID] && nd.UserName == d.Account {
			if err := s.HS.DeleteNode(ctx, nd.ID); err != nil {
				return n, err
			}
			gone = append(gone, nd.NodeKey)
			n++
		}
	}
	if s.Revoke != nil && len(gone) > 0 {
		if err := s.Revoke(ctx, gone); err != nil {
			log.Printf("enroll: relay revoke: %v (relays will learn on the next check)", err)
		}
	}
	// Expire every join credential ever issued for this device so an unused
	// pre-auth key cannot be redeemed after unlink.
	for _, kid := range d.KeyIDs {
		if err := s.HS.ExpireKey(ctx, kid); err != nil {
			low := strings.ToLower(err.Error())
			if strings.Contains(low, "already expired") || strings.Contains(low, "not found") {
				continue
			}
			return n, fmt.Errorf("expire pre-auth key %d: %w", kid, err)
		}
	}
	delete(s.devices, deviceID)
	if err := s.save(); err != nil {
		s.devices[deviceID] = d
		return n, err
	}
	log.Printf("enroll: removed device=%s nodes=%d keys_expired=%d", deviceID, n, len(d.KeyIDs))
	return n, nil
}

func httpErr(w http.ResponseWriter, code int, word, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": word, "message": msg})
}

// CLI talks to headscale through its own command line over the local socket.
type CLI struct {
	Bin, Config string
}

func (c CLI) run(ctx context.Context, out any, args ...string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.Bin == "" || strings.TrimSpace(c.Bin) != c.Bin || c.Config == "" || strings.TrimSpace(c.Config) != c.Config {
		return errors.New("headscale: invalid bin or config path")
	}
	for i := 0; i < len(c.Bin); i++ {
		if c.Bin[i] < 0x20 || c.Bin[i] == 0x7f {
			return errors.New("headscale: invalid bin path")
		}
	}
	for i := 0; i < len(c.Config); i++ {
		if c.Config[i] < 0x20 || c.Config[i] == 0x7f {
			return errors.New("headscale: invalid config path")
		}
	}
	if len(args) == 0 {
		return errors.New("headscale: missing command arguments")
	}
	for _, a := range args {
		for i := 0; i < len(a); i++ {
			if a[i] < 0x20 || a[i] == 0x7f {
				return errors.New("headscale: invalid argument control character")
			}
		}
	}
	sub := args[0]
	fullArgs := append([]string{"-c", c.Config, "-o", "json", "--force"}, args...)
	cmd := exec.CommandContext(ctx, c.Bin, fullArgs...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("headscale %s: %v: %s", sub, err, strings.TrimSpace(lastLine(se.String())))
	}
	if out == nil {
		return nil
	}
	const maxCLIOutBytes = 16 << 20
	if so.Len() > maxCLIOutBytes {
		return errors.New("headscale: output exceeds 16 MiB limit")
	}
	return json.Unmarshal(so.Bytes(), out)
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		return s[i+1:]
	}
	return s
}

type hsUser struct {
	ID   uint64 `json:"id"`
	Name string `json:"name"`
}

func (c CLI) EnsureUser(ctx context.Context, name string) (uint64, error) {
	find := func() (uint64, bool, error) {
		var us []hsUser
		if err := c.run(ctx, &us, "users", "list"); err != nil {
			return 0, false, err
		}
		for _, u := range us {
			if u.Name == name {
				return u.ID, true, nil
			}
		}
		return 0, false, nil
	}
	if id, ok, err := find(); err != nil || ok {
		return id, err
	}
	if err := c.run(ctx, nil, "users", "create", name); err != nil {
		return 0, err
	}
	id, ok, err := find()
	if err == nil && !ok {
		err = errors.New("user not found after create")
	}
	return id, err
}

func (c CLI) CreateKey(ctx context.Context, userID uint64, ttl time.Duration) (string, uint64, error) {
	var k struct {
		ID  uint64 `json:"id"`
		Key string `json:"key"`
	}
	err := c.run(ctx, &k, "preauthkeys", "create", "--user", fmt.Sprint(userID), "--expiration", fmt.Sprintf("%dm", keyTTLMinutes(ttl)))
	return k.Key, k.ID, err
}

func (c CLI) ExpireKey(ctx context.Context, id uint64) error {
	return c.run(ctx, nil, "preauthkeys", "expire", "--id", fmt.Sprint(id))
}

func (c CLI) Nodes(ctx context.Context) ([]Node, error) {
	var raw []struct {
		ID      uint64 `json:"id"`
		Name    string `json:"given_name"`
		NodeKey string `json:"node_key"`
		User    hsUser `json:"user"`
		PAK     *struct {
			ID uint64 `json:"id"`
		} `json:"pre_auth_key"`
	}
	if err := c.run(ctx, &raw, "nodes", "list"); err != nil {
		return nil, err
	}
	out := make([]Node, 0, len(raw))
	for _, r := range raw {
		n := Node{ID: r.ID, Name: r.Name, NodeKey: r.NodeKey, UserName: r.User.Name}
		if r.PAK != nil {
			n.KeyID = r.PAK.ID
		}
		out = append(out, n)
	}
	return out, nil
}

func (c CLI) DeleteNode(ctx context.Context, id uint64) error {
	return c.run(ctx, nil, "nodes", "delete", "--identifier", fmt.Sprint(id))
}
