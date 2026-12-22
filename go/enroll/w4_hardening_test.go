package enroll

import (
	"context"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type stubHS struct{}

func (stubHS) EnsureUser(context.Context, string) (uint64, error) { return 1, nil }
func (stubHS) CreateKey(context.Context, uint64, time.Duration) (string, uint64, error) {
	return "enroll-hs-key-test", 42, nil
}
func (stubHS) ExpireKey(context.Context, uint64) error  { return nil }
func (stubHS) Nodes(context.Context) ([]Node, error)    { return nil, nil }
func (stubHS) DeleteNode(context.Context, uint64) error { return nil }

func TestW4_VPQN_W4_02_NegativeKeyTTLAndStrictJSON(t *testing.T) {
	s := &Server{
		HS:         stubHS{},
		ControlURL: "https://ctrl.example.invalid",
		Secret:     "enroll-fix-" + strings.Repeat("b", 10),
		StatePath:  filepath.Join(t.TempDir(), "state.json"),
		KeyTTL:     -5 * time.Minute,
	}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	// 1. Negative KeyTTL must fall back to default 10m (600s), never return negative ExpiresIn.
	res, code, err := s.Enroll(context.Background(), EnrollRequest{Account: "alice", DeviceID: "dev-1", DeviceName: "laptop"})
	if err != nil || code != 200 {
		t.Fatalf("Enroll failed: code=%d err=%v", code, err)
	}
	if res.ExpiresIn <= 0 {
		t.Fatalf("Enroll returned non-positive ExpiresIn=%d for negative KeyTTL", res.ExpiresIn)
	}

	// 2. Duplicate JSON keys on POST /v1/enroll must return 400.
	req := httptest.NewRequest("POST", "/v1/enroll", strings.NewReader(`{"account":"alice","account":"eve","device_id":"dev-2"}`))
	req.Header.Set("Authorization", "Bearer "+"enroll-fix-"+strings.Repeat("b", 10))
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("/v1/enroll accepted duplicate JSON keys: code=%d", rr.Code)
	}

	// 3. Duplicate JSON keys in Load() state file must be rejected.
	badState := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badState, []byte(`{"d1":{"account":"a","key_ids":[]},"d1":{"account":"b","key_ids":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := &Server{StatePath: badState}
	if err := s2.Load(); err == nil {
		t.Fatalf("Load accepted duplicate JSON keys in enroll state")
	}
}

func TestW4_FuzzEnrollW4Property(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122222))
	checks := 0
	const total = 1000
	s := &Server{Secret: "enroll-fix-" + strings.Repeat("b", 10), StatePath: filepath.Join(t.TempDir(), "s.json")}
	_ = s.Load()
	payloads := []string{
		`{"account":"a","account":"b","device_id":"d"}`,
		`{"account":"a","device_id":"d"}{}`,
		`{"account":"a"} trailing`,
		`{bad`,
		`[]`,
	}
	for i := 0; i < total; i++ {
		raw := payloads[rng.Intn(len(payloads))]
		req := httptest.NewRequest("POST", "/v1/enroll", strings.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+"enroll-fix-"+strings.Repeat("b", 10))
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on %q, got %d", raw, rr.Code)
		}
		checks++
	}
	t.Logf("ENROLL_W4_CHECKS=%d", checks)
}
