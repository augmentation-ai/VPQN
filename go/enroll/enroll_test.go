package enroll

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeHS struct {
	users     map[string]uint64
	keys      uint64
	expired   []uint64
	expireErr error
	nodes     []Node
	down      bool
}

func (f *fakeHS) EnsureUser(_ context.Context, n string) (uint64, error) {
	if f.down {
		return 0, fmt.Errorf("unreachable")
	}
	if f.users[n] == 0 {
		f.users[n] = uint64(len(f.users) + 1)
	}
	return f.users[n], nil
}
func (f *fakeHS) CreateKey(context.Context, uint64, time.Duration) (string, uint64, error) {
	f.keys++
	return fmt.Sprintf("hskey-auth-%d", f.keys), f.keys, nil
}
func (f *fakeHS) ExpireKey(_ context.Context, id uint64) error {
	if f.expireErr != nil {
		return f.expireErr
	}
	f.expired = append(f.expired, id)
	return nil
}
func (f *fakeHS) Nodes(context.Context) ([]Node, error) { return f.nodes, nil }
func (f *fakeHS) DeleteNode(_ context.Context, id uint64) error {
	var keep []Node
	for _, n := range f.nodes {
		if n.ID != id {
			keep = append(keep, n)
		}
	}
	f.nodes = keep
	return nil
}

func newServer(t *testing.T, hs *fakeHS) (*Server, *[]string) {
	var revoked []string
	s := &Server{HS: hs, ControlURL: "http://ctl", Secret: strings.Repeat("s", 32), StatePath: filepath.Join(t.TempDir(), "state.json"),
		Revoke: func(_ context.Context, k []string) error { revoked = append(revoked, k...); return nil }}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	return s, &revoked
}

func do(s *Server, method, path, secret, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+secret)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestEnrollAndRemove(t *testing.T) {
	hs := &fakeHS{users: map[string]uint64{}}
	s, revoked := newServer(t, hs)
	sec := s.Secret
	if w := do(s, "POST", "/v1/enroll", "wrong-secret-wrong-secret", `{"account":"a","device_id":"d1"}`); w.Code != 401 {
		t.Fatalf("bad secret accepted: %d", w.Code)
	}
	w := do(s, "POST", "/v1/enroll", sec, `{"account":"alice","device_id":"ph_1","device_name":"Alice laptop"}`)
	var r EnrollResponse
	json.Unmarshal(w.Body.Bytes(), &r)
	if w.Code != 200 || r.Key == "" || r.ControlURL != "http://ctl" {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	// Renewal for the same device adds a key id; the other account cannot take the device.
	do(s, "POST", "/v1/enroll", sec, `{"account":"alice","device_id":"ph_1"}`)
	if w := do(s, "POST", "/v1/enroll", sec, `{"account":"mallory","device_id":"ph_1"}`); w.Code != 409 {
		t.Fatalf("cross-account device takeover: %d", w.Code)
	}
	if w := do(s, "POST", "/v1/enroll", sec, `{"account":"a b","device_id":"x"}`); w.Code != 400 {
		t.Fatalf("unsafe account accepted: %d", w.Code)
	}
	hs.nodes = []Node{
		{ID: 1, KeyID: 1, NodeKey: "nodekey:old", UserName: "alice"},
		{ID: 2, KeyID: 2, NodeKey: "nodekey:renewed", UserName: "alice"},
		{ID: 3, KeyID: 9, NodeKey: "nodekey:other-device", UserName: "alice"},
		{ID: 4, KeyID: 1, NodeKey: "nodekey:other-user-same-keyid", UserName: "bob"},
	}
	// State survives a restart.
	s2, revoked2 := newServer(t, hs)
	s2.StatePath = s.StatePath
	s2.Load()
	s2.Revoke = func(_ context.Context, k []string) error { *revoked = append(*revoked, k...); return nil }
	_ = revoked2
	w = do(s2, "DELETE", "/v1/devices/ph_1", sec, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"nodes_deleted":2`) {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	if len(hs.nodes) != 2 || hs.nodes[0].ID != 3 || hs.nodes[1].ID != 4 {
		t.Fatalf("wrong nodes deleted: %+v", hs.nodes)
	}
	if strings.Join(*revoked, ",") != "nodekey:old,nodekey:renewed" {
		t.Fatalf("relays not told: %v", *revoked)
	}
	if len(hs.expired) != 2 || hs.expired[0] != 1 || hs.expired[1] != 2 {
		t.Fatalf("join keys not expired on remove: %v", hs.expired)
	}
	if w := do(s2, "DELETE", "/v1/devices/ph_1", sec, ""); !strings.Contains(w.Body.String(), `"nodes_deleted":0`) {
		t.Fatalf("second remove: %s", w.Body)
	}
}

func TestRemoveExpiresUnusedJoinKeys(t *testing.T) {
	hs := &fakeHS{users: map[string]uint64{}}
	s, _ := newServer(t, hs)
	sec := s.Secret

	// Device enrolls twice but NEVER joins headscale (zero nodes registered).
	if w := do(s, "POST", "/v1/enroll", sec, `{"account":"alice","device_id":"ph_unused","device_name":"Pending"}`); w.Code != 200 {
		t.Fatalf("enroll 1: %d %s", w.Code, w.Body)
	}
	if w := do(s, "POST", "/v1/enroll", sec, `{"account":"alice","device_id":"ph_unused","device_name":"Pending"}`); w.Code != 200 {
		t.Fatalf("enroll 2: %d %s", w.Code, w.Body)
	}

	// If ExpireKey fails transiently, Remove fails and preserves state for retry.
	hs.expireErr = fmt.Errorf("headscale busy")
	if w := do(s, "DELETE", "/v1/devices/ph_unused", sec, ""); w.Code != 500 {
		t.Fatalf("expected 500 when expire fails, got %d %s", w.Code, w.Body)
	}

	// Retry once headscale recovers: both unused join keys must be expired.
	hs.expireErr = nil
	w := do(s, "DELETE", "/v1/devices/ph_unused", sec, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"nodes_deleted":0`) {
		t.Fatalf("remove unused device: %d %s", w.Code, w.Body)
	}
	if len(hs.expired) != 2 || hs.expired[0] != 1 || hs.expired[1] != 2 {
		t.Fatalf("unused join keys were not revoked: %v", hs.expired)
	}
}

func TestEnrollRateLimitAndOutage(t *testing.T) {
	hs := &fakeHS{users: map[string]uint64{}}
	s, _ := newServer(t, hs)
	for i := 0; i < 10; i++ {
		if w := do(s, "POST", "/v1/enroll", s.Secret, fmt.Sprintf(`{"account":"alice","device_id":"d%d"}`, i)); w.Code != 200 {
			t.Fatalf("enroll %d: %d", i, w.Code)
		}
	}
	if w := do(s, "POST", "/v1/enroll", s.Secret, `{"account":"alice","device_id":"d99"}`); w.Code != 429 {
		t.Fatalf("rate limit: %d", w.Code)
	}
	hs.down = true
	if w := do(s, "POST", "/v1/enroll", s.Secret, `{"account":"bob","device_id":"b1"}`); w.Code != 502 {
		t.Fatalf("outage must be 502: %d", w.Code)
	}
	_ = http.StatusOK
}
