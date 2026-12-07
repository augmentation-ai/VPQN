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
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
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

// Load reads saved device state.
func (s *Server) Load() error {
	s.devices, s.recent = map[string]*Device{}, map[string][]time.Time{}
	b, err := os.ReadFile(s.StatePath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &s.devices)
}

func (s *Server) save() error {
	b, _ := json.MarshalIndent(s.devices, "", " ")
	tmp := s.StatePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.StatePath)
}

func (s *Server) authed(r *http.Request) bool {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return s.Secret != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.Secret)) == 1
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
	if !s.authed(r) {
		httpErr(w, 401, "unauthorized", "Service credential missing or wrong.")
		return
	}
	switch {
	case r.Method == "POST" && r.URL.Path == "/v1/enroll":
		var req EnrollRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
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
		n, err := s.Remove(r.Context(), strings.TrimPrefix(r.URL.Path, "/v1/devices/"))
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
func (s *Server) Enroll(ctx context.Context, req EnrollRequest) (*EnrollResponse, int, error) {
	if !safe.MatchString(req.Account) || !safe.MatchString(req.DeviceID) {
		return nil, 400, errors.New("account and device_id must be 1-120 of A-Z a-z 0-9 . _ @ -")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var keep []time.Time
	for _, t := range s.recent[req.Account] {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= 10 {
		return nil, 429, errors.New("too many enrolments for this account; try again in a minute")
	}
	s.recent[req.Account] = append(keep, now)
	if d, ok := s.devices[req.DeviceID]; ok && d.Account != req.Account {
		return nil, 409, errors.New("device belongs to another account")
	}
	uid, err := s.HS.EnsureUser(ctx, req.Account)
	if err != nil {
		return nil, 502, fmt.Errorf("coordination server: %w", err)
	}
	ttl := s.KeyTTL
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	key, kid, err := s.HS.CreateKey(ctx, uid, ttl)
	if err != nil {
		return nil, 502, fmt.Errorf("coordination server: %w", err)
	}
	d := s.devices[req.DeviceID]
	if d == nil {
		d = &Device{Account: req.Account}
		s.devices[req.DeviceID] = d
	}
	d.Name = req.DeviceName
	d.KeyIDs = append(d.KeyIDs, kid)
	if err := s.save(); err != nil {
		return nil, 500, err
	}
	log.Printf("enroll: account=%s device=%s key_id=%d", req.Account, req.DeviceID, kid)
	return &EnrollResponse{ControlURL: s.ControlURL, Key: key, ExpiresIn: int(ttl.Seconds())}, 200, nil
}

// Remove deletes every node the device ever enrolled and tells the relays.
func (s *Server) Remove(ctx context.Context, deviceID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceID]
	if !ok {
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
	log.Printf("enroll: removed device=%s nodes=%d keys_expired=%d", deviceID, n, len(d.KeyIDs))
	return n, s.save()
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
	args = append([]string{"-c", c.Config, "-o", "json", "--force"}, args...)
	cmd := exec.CommandContext(ctx, c.Bin, args...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("headscale %s: %v: %s", args[5], err, strings.TrimSpace(lastLine(se.String())))
	}
	if out == nil {
		return nil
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
	err := c.run(ctx, &k, "preauthkeys", "create", "--user", fmt.Sprint(userID), "--expiration", fmt.Sprintf("%dm", int(ttl.Minutes())))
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
