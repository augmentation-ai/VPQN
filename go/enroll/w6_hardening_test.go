package enroll

import (
	"context"
	"errors"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type w6FakeHS struct {
	nextID uint64
	lastT  time.Duration
}

func (f *w6FakeHS) EnsureUser(ctx context.Context, name string) (uint64, error) { return 1, nil }
func (f *w6FakeHS) CreateKey(ctx context.Context, userID uint64, ttl time.Duration) (string, uint64, error) {
	f.nextID++
	f.lastT = ttl
	return "k-" + nameFromID(f.nextID), f.nextID, nil
}
func (f *w6FakeHS) ExpireKey(ctx context.Context, id uint64) error { return nil }
func (f *w6FakeHS) Nodes(ctx context.Context) ([]Node, error)      { return nil, nil }
func (f *w6FakeHS) DeleteNode(ctx context.Context, id uint64) error {
	return errors.New("unused")
}

func nameFromID(id uint64) string {
	return strings.Repeat("a", int(id%8)+1)
}

func TestW6_VPQN_W6_02_AuthCutPrefixDeviceIDAndRollbackOnSaveFail(t *testing.T) {
	secret := "enroll-w6-secret-0123456789"
	dir := t.TempDir()
	s := &Server{
		HS:        &w6FakeHS{},
		Secret:    secret,
		StatePath: filepath.Join(dir, "state.json"),
		KeyTTL:    5 * time.Minute,
	}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}

	// 1. Authorization without exact "Bearer " prefix must return 401.
	for _, hdr := range []string{"", secret, "bearer " + secret, "Basic " + secret, "Bearer\t" + secret, "Bearer "} {
		req := httptest.NewRequest("POST", "/v1/enroll", strings.NewReader(`{"account":"acct","device_id":"dev1","device_name":"phone"}`))
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("/v1/enroll accepted bad Authorization header %q: code=%d", hdr, rr.Code)
		}
	}

	// 2. "." and ".." device_id and control chars in device_name must be rejected with 400.
	for _, bad := range []EnrollRequest{
		{Account: "acct", DeviceID: ".", DeviceName: "ok"},
		{Account: "acct", DeviceID: "..", DeviceName: "ok"},
		{Account: ".", DeviceID: "dev1", DeviceName: "ok"},
		{Account: "..", DeviceID: "dev1", DeviceName: "ok"},
		{Account: "acct", DeviceID: "dev1", DeviceName: "bad\nname"},
		{Account: "acct", DeviceID: "dev1", DeviceName: "bad\x00name"},
		{Account: "acct", DeviceID: "dev1", DeviceName: strings.Repeat("x", 200)},
	} {
		if _, code, err := s.Enroll(context.Background(), bad); err == nil || code != 400 {
			t.Fatalf("Enroll accepted bad request %+v: code=%d err=%v", bad, code, err)
		}
	}

	// 3. Failed save() in Enroll must roll back s.devices in memory.
	roDir := filepath.Join(dir, "missing-dir")
	sBad := &Server{
		HS:        &w6FakeHS{},
		Secret:    secret,
		StatePath: filepath.Join(roDir, "state.json"),
		KeyTTL:    time.Minute,
	}
	if err := sBad.Load(); err != nil {
		t.Fatal(err)
	}
	if _, code, err := sBad.Enroll(context.Background(), EnrollRequest{Account: "acct", DeviceID: "dev-rb", DeviceName: "phone"}); err == nil || code != 500 {
		t.Fatalf("expected save failure 500, got code=%d err=%v", code, err)
	}
	if _, ok := sBad.devices["dev-rb"]; ok {
		t.Fatalf("Enroll left unsaved device dev-rb in memory after save() failure")
	}

	// 4. Failed save() in Remove must restore device in memory.
	okPath := filepath.Join(dir, "rm-state.json")
	sRm := &Server{HS: &w6FakeHS{}, Secret: secret, StatePath: okPath, KeyTTL: time.Minute}
	_ = sRm.Load()
	if _, _, err := sRm.Enroll(context.Background(), EnrollRequest{Account: "acct", DeviceID: "dev-keep", DeviceName: "phone"}); err != nil {
		t.Fatal(err)
	}
	sRm.StatePath = filepath.Join(dir, "no-such-dir", "state.json")
	if _, err := sRm.Remove(context.Background(), "dev-keep"); err == nil {
		t.Fatalf("expected Remove save failure")
	}
	if _, ok := sRm.devices["dev-keep"]; !ok {
		t.Fatalf("Remove dropped dev-keep from memory after save() failure")
	}
	_ = os.Remove(okPath)

	// 5. Sub-minute TTL helper must clamp to >= 1m (never "0m").
	if got := keyTTLMinutes(30 * time.Second); got != 1 {
		t.Fatalf("keyTTLMinutes(30s) = %d, want 1", got)
	}
	if got := keyTTLMinutes(90 * time.Second); got != 2 {
		t.Fatalf("keyTTLMinutes(90s) = %d, want 2", got)
	}

	// 6. Expired rate-limit buckets must be pruned from s.recent.
	s.recent["stale-acct"] = []time.Time{time.Now().Add(-5 * time.Minute)}
	if _, _, err := s.Enroll(context.Background(), EnrollRequest{Account: "fresh-acct", DeviceID: "dev-fresh", DeviceName: "p"}); err != nil {
		t.Fatal(err)
	}
	if _, still := s.recent["stale-acct"]; still {
		t.Fatalf("expired s.recent bucket was not pruned")
	}
}

func TestW6_FuzzEnrollValidation(t *testing.T) {
	s := &Server{HS: &w6FakeHS{}, Secret: "efz-" + strings.Repeat("c", 14), StatePath: filepath.Join(t.TempDir(), "s.json")}
	_ = s.Load()
	rng := mrand.New(mrand.NewSource(2026122262))
	badIDs := []string{".", "..", "", "a/b", "a b", "a\x00b", "a..b/../c"}
	checks := 0
	for i := 0; i < 1500; i++ {
		switch i % 3 {
		case 0:
			id := badIDs[rng.Intn(len(badIDs))]
			if _, code, err := s.Enroll(context.Background(), EnrollRequest{Account: "acct", DeviceID: id, DeviceName: "d"}); err == nil || code != 400 {
				t.Fatalf("accepted bad device_id %q: code=%d", id, code)
			}
		case 1:
			req := httptest.NewRequest("POST", "/v1/enroll", strings.NewReader(`{}`))
			req.Header.Set("Authorization", s.Secret)
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("accepted raw secret without Bearer prefix: %d", rr.Code)
			}
		case 2:
			sec := time.Duration(rng.Intn(600)) * time.Second
			if keyTTLMinutes(sec) < 1 {
				t.Fatalf("keyTTLMinutes(%v) < 1", sec)
			}
		}
		checks++
	}
	t.Logf("ENROLL_W6_CHECKS=%d", checks)
}
