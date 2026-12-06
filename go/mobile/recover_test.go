package mobile

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/vpqn/vpqn"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
)

func loginControl(t *testing.T) string {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	c := &testcontrol.Server{RequireAuth: true, DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{900: {RegionID: 900, RegionCode: "none",
		Nodes: []*tailcfg.DERPNode{{Name: "900a", RegionID: 900, HostName: "127.0.0.1", IPv4: "127.0.0.1", DERPPort: 1, STUNPort: -1, InsecureForTests: true}}}}}}
	c.HTTPTestServer = httptest.NewUnstartedServer(c)
	c.HTTPTestServer.Start()
	t.Cleanup(c.HTTPTestServer.Close)
	return c.HTTPTestServer.URL
}

// The app died mid-join; on its next keyless Start the library reports
// ErrNeedsKey and the half-made state is gone from disk, so the app enrols again.
func TestMobileRecoversInterruptedJoin(t *testing.T) {
	joinTimeout = 3 * time.Second
	t.Cleanup(func() { joinTimeout = JoinTimeout })
	url, dir := loginControl(t), t.TempDir()
	if err := Start(dir, url, "", "x", ""); err == nil {
		t.Fatal("a join with no login must not succeed")
	}
	if _, err := os.Stat(filepath.Join(dir, "tsnet", "tailscaled.state")); err != nil {
		t.Fatalf("no half state to test with: %v", err)
	}
	if err := Start(dir, "", "", "x", ""); !errors.Is(err, vpqn.ErrNeedsKey) {
		t.Fatalf("want ErrNeedsKey, got %v", err)
	}
	for _, f := range []string{"tsnet", "control.url", "joined"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s still on disk after recovery", f)
		}
	}
}

// Forget is the app's explicit wipe (after ErrLoggedOut, or to retry Leave).
func TestForgetRefusesWhileBusy(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "tsnet"), 0o700)
	os.WriteFile(filepath.Join(dir, "control.url"), []byte("http://127.0.0.1:1\n"), 0o600)
	mu.Lock()
	joining = &attempt{cancel: func() {}}
	mu.Unlock()
	err := Forget(dir)
	mu.Lock()
	joining = nil
	mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("Forget during a join: want busy, got %v", err)
	}
	if err := Forget(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tsnet")); !os.IsNotExist(err) {
		t.Error("node state kept")
	}
}

func TestForgetRefusesBadDir(t *testing.T) {
	for _, d := range []string{"", "/", "relative/dir", "."} {
		if err := Forget(d); err == nil {
			t.Errorf("Forget(%q) must refuse", d)
		}
	}
}

func TestCrashLogPath(t *testing.T) {
	if err := CrashLog("relative/crash.log"); err == nil {
		t.Error("a relative crash log path must be refused")
	}
	p := filepath.Join(t.TempDir(), "crash.log")
	if err := CrashLog(p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { CrashLog("") })
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("crash log must be private (0600): %v %v", fi, err)
	}
}
