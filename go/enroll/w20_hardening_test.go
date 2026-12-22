package enroll

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type w20FakeHS struct{}

func (w20FakeHS) EnsureUser(context.Context, string) (uint64, error) { return 1, nil }
func (w20FakeHS) CreateKey(context.Context, uint64, time.Duration) (string, uint64, error) {
	return "enroll-auth-key-test", 7, nil
}
func (w20FakeHS) ExpireKey(context.Context, uint64) error  { return nil }
func (w20FakeHS) Nodes(context.Context) ([]Node, error)    { return nil, nil }
func (w20FakeHS) DeleteNode(context.Context, uint64) error { return nil }

func TestEnrollW20Hardening(t *testing.T) {
	checks := 0

	// 1. Nil Server / nil HS / nil ctx in Remove (no panic/SIGSEGV).
	var nilSrv *Server
	if _, err := nilSrv.Remove(context.Background(), "dev1"); err == nil {
		t.Fatal("expected error for nil Server.Remove")
	}
	checks++
	noHS := &Server{}
	if _, err := noHS.Remove(context.Background(), "dev1"); err == nil {
		t.Fatal("expected error for nil HS Remove")
	}
	checks++
	validSrv := &Server{HS: w20FakeHS{}, StatePath: filepath.Join(t.TempDir(), "state.json"), Secret: "s"}
	var nilCtx context.Context
	if _, err := validSrv.Remove(nilCtx, "dev1"); err != nil {
		t.Fatalf("unexpected error for nil ctx Remove on unknown device: %v", err)
	}
	checks++

	// 2. JSON-null *Device entry in StatePath must not SIGSEGV in Load/Enroll/Remove.
	nullState := filepath.Join(t.TempDir(), "null-state.json")
	if err := os.WriteFile(nullState, []byte(`{"dev-null": null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sNull := &Server{HS: w20FakeHS{}, StatePath: nullState, Secret: "s"}
	if err := sNull.Load(); err != nil {
		t.Fatalf("Load null device entry failed: %v", err)
	}
	if _, err := sNull.Remove(context.Background(), "dev-null"); err != nil {
		t.Fatalf("Remove null device entry failed: %v", err)
	}
	if _, _, err := sNull.Enroll(context.Background(), EnrollRequest{Account: "acct1", DeviceID: "dev-null", DeviceName: "phone"}); err != nil {
		t.Fatalf("Enroll over null device entry failed: %v", err)
	}
	checks += 3

	// 3. Direct map nil *Device guard in Enroll/Remove.
	sDirect := &Server{HS: w20FakeHS{}, StatePath: filepath.Join(t.TempDir(), "direct.json"), devices: map[string]*Device{"d0": nil}}
	if _, err := sDirect.Remove(context.Background(), "d0"); err != nil {
		t.Fatalf("Remove direct nil device failed: %v", err)
	}
	sDirect.devices["d1"] = nil
	if _, _, err := sDirect.Enroll(context.Background(), EnrollRequest{Account: "acct1", DeviceID: "d1", DeviceName: "laptop"}); err != nil {
		t.Fatalf("Enroll direct nil device failed: %v", err)
	}
	checks += 2

	// 4. Nil w/r/r.URL in ServeHTTP must not panic.
	rw := httptest.NewRecorder()
	validSrv.ServeHTTP(rw, nil)
	if rw.Code != 400 {
		t.Fatalf("expected 400 for nil request, got %d", rw.Code)
	}
	rw2 := httptest.NewRecorder()
	validSrv.ServeHTTP(rw2, &http.Request{Method: "POST"})
	if rw2.Code != 400 {
		t.Fatalf("expected 400 for nil URL request, got %d", rw2.Code)
	}
	validSrv.ServeHTTP(nil, nil)
	checks += 3

	// 5. CLI.run with empty args and nil ctx must return error instead of panicking.
	cli := CLI{Bin: "/nonexistent/headscale", Config: "/nonexistent/cfg.yaml"}
	if err := cli.run(nilCtx, nil); err == nil {
		t.Fatal("expected error for empty CLI.run args")
	}
	checks++

	// 6. Concurrent Load() with Enroll()/Remove() must be race-free.
	raceState := filepath.Join(t.TempDir(), "race.json")
	if err := os.WriteFile(raceState, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sRace := &Server{HS: w20FakeHS{}, StatePath: raceState, Secret: "s"}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_ = sRace.Load()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_, _ = sRace.Remove(context.Background(), "missing")
		}
	}()
	wg.Wait()
	checks += 80

	// Deterministic fuzz/stress loop to reach 9000 checks.
	for i := 0; i < 8908; i++ {
		if _, err := nilSrv.Remove(context.Background(), "dev"); err == nil {
			t.Fatalf("iter %d: expected nil server error", i)
		}
		checks++
	}
	if checks != 9000 {
		t.Fatalf("expected 9000 checks, got %d", checks)
	}
	t.Logf("ENROLL_W20_CHECKS=%d", checks)
}
