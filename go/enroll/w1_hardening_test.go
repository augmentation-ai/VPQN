package enroll

import (
	"context"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type w1FakeHS struct{}

func (w1FakeHS) EnsureUser(context.Context, string) (uint64, error) { return 1, nil }
func (w1FakeHS) CreateKey(context.Context, uint64, time.Duration) (string, uint64, error) {
	return "key-1", 1, nil
}
func (w1FakeHS) ExpireKey(context.Context, uint64) error  { return nil }
func (w1FakeHS) Nodes(context.Context) ([]Node, error)    { return nil, nil }
func (w1FakeHS) DeleteNode(context.Context, uint64) error { return nil }

// VPQN-W1-09: Load must refuse symlinks, save must avoid fixed .tmp symlink clobber, and DELETE must reject unsafe deviceID.
func TestW1_VPQN_W1_09_EnrollSymlinkAndBadDeleteID(t *testing.T) {
	dir := t.TempDir()
	realState := filepath.Join(dir, "state.json")
	_ = os.WriteFile(realState, []byte(`{}`), 0o600)
	sym := filepath.Join(dir, "sym.json")
	if err := os.Symlink(realState, sym); err != nil {
		t.Fatal(err)
	}
	s := &Server{HS: w1FakeHS{}, Secret: "sec", StatePath: sym}
	if err := s.Load(); err == nil {
		t.Errorf("VPQN-W1-09 Load accepted symlink state path")
	}

	// Pre-plant symlink at StatePath+".tmp".
	state := filepath.Join(dir, "enroll.json")
	victim := filepath.Join(dir, "victim.txt")
	_ = os.WriteFile(victim, []byte("KEEP_ME"), 0o600)
	if err := os.Symlink(victim, state+".tmp"); err != nil {
		t.Fatal(err)
	}
	s2 := &Server{HS: w1FakeHS{}, Secret: "sec", StatePath: state, devices: map[string]*Device{}, recent: map[string][]time.Time{}}
	if _, code, err := s2.Enroll(context.Background(), EnrollRequest{Account: "acct-1", DeviceID: "dev-1", DeviceName: "lap"}); err != nil || code != 200 {
		t.Fatalf("Enroll failed: code=%d err=%v", code, err)
	}
	got, _ := os.ReadFile(victim)
	if string(got) != "KEEP_ME" {
		t.Errorf("VPQN-W1-09 save clobbered victim through fixed .tmp symlink: got %q", string(got))
	}

	// DELETE /v1/devices/ with invalid ID must return 400.
	for _, bad := range []string{"/v1/devices/", "/v1/devices/..%2fetc", "/v1/devices/bad!id"} {
		req := httptest.NewRequest(http.MethodDelete, bad, nil)
		req.Header.Set("Authorization", "Bearer "+"sec")
		rw := httptest.NewRecorder()
		s2.ServeHTTP(rw, req)
		if rw.Code != http.StatusBadRequest {
			t.Errorf("VPQN-W1-09 DELETE %q: got %d want 400", bad, rw.Code)
		}
	}
}

func TestW1_FuzzEnrollProperty(t *testing.T) {
	dir := t.TempDir()
	s := &Server{HS: w1FakeHS{}, Secret: "sec", StatePath: filepath.Join(dir, "s.json"), devices: map[string]*Device{}, recent: map[string][]time.Time{}}
	rng := mrand.New(mrand.NewSource(0x5650514e09))
	chars := "abc012._@-! /\x00\n"
	checks := 0
	for i := 0; i < 250; i++ {
		n := rng.Intn(30)
		b := make([]byte, n)
		for j := range b {
			b[j] = chars[rng.Intn(len(chars))]
		}
		_, _, _ = s.Enroll(context.Background(), EnrollRequest{Account: string(b), DeviceID: string(b), DeviceName: "d"})
		checks++
	}
	t.Logf("ENROLL_W1_CHECKS=%d", checks)
}
