package vpqn

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
)

// Restart rules (found on a real phone, hardened after review):
//   - a keyless restart of a registered node rejoins (and keeps rejoining);
//   - saved state that never finished a join fails fast with ErrNeedsKey;
//   - only state with positive proof of an unfinished join is forgotten;
//   - a node that did join and is then asked to log in gets ErrLoggedOut and
//     keeps its identity (a removal on the coordinator is not auto-undone),
//     with or without the joined marker;
//   - a restart naming another coordinator is refused before any write;
//   - an unreachable coordinator never costs the device its identity.

func testControl(t *testing.T, requireAuth bool) *testcontrol.Server {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	c := &testcontrol.Server{DERPMap: deadDERP(), RequireAuth: requireAuth}
	c.HTTPTestServer = httptest.NewUnstartedServer(c)
	c.HTTPTestServer.Start()
	t.Cleanup(c.HTTPTestServer.Close)
	return c
}

// deadDERP is a relay map that points nowhere: registration does not need one.
func deadDERP() *tailcfg.DERPMap {
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{900: {RegionID: 900, RegionCode: "none",
		Nodes: []*tailcfg.DERPNode{{Name: "900a", RegionID: 900, HostName: "127.0.0.1", IPv4: "127.0.0.1", DERPPort: 1, STUNPort: -1, InsecureForTests: true}}}}}
}

func startFor(t *testing.T, dir, control string, timeout time.Duration) (*Node, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout+5*time.Second)
	defer cancel()
	return Start(ctx, Config{Dir: dir, Hostname: "dev", ControlURL: control, JoinTimeout: timeout})
}

func stateKept(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, "tsnet", "tailscaled.state")); err != nil {
		t.Errorf("identity lost: %v", err)
	}
	if loadControl(dir) == "" {
		t.Error("saved coordinator lost")
	}
}

func TestKeylessRestartRejoins(t *testing.T) {
	c := testControl(t, false)
	dir := t.TempDir()
	for i := range 3 {
		ctl := ""
		if i == 0 {
			ctl = c.HTTPTestServer.URL
		}
		n, err := startFor(t, dir, ctl, 20*time.Second)
		if err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		n.Close()
		if !hasJoined(dir) {
			t.Fatalf("start %d: joined marker missing", i)
		}
	}
}

func TestInterruptedJoinNeedsKey(t *testing.T) {
	c := testControl(t, true)
	dir := t.TempDir()
	// First join is interrupted: the server wants a login that never comes.
	if _, err := startFor(t, dir, c.HTTPTestServer.URL, 3*time.Second); err == nil {
		t.Fatal("join without login must not succeed")
	}
	if _, err := os.Stat(filepath.Join(dir, "tsnet", "tailscaled.state")); err != nil {
		t.Fatalf("no half state was left to test with: %v", err)
	}
	t0 := time.Now()
	_, err := startFor(t, dir, "", 30*time.Second)
	if !errors.Is(err, ErrNeedsKey) {
		t.Fatalf("want ErrNeedsKey, got %v", err)
	}
	if d := time.Since(t0); d > 15*time.Second {
		t.Errorf("took %s; must fail fast, not wait out the join timeout", d)
	}
}

// swapControl is one coordinator URL whose server can be replaced, so a
// registered node can meet a coordinator that no longer knows it (as after a
// removal). Stock headscale removal is also checked in lab/e2e-reliability.sh (R12).
type swapControl struct {
	cur atomic.Pointer[testcontrol.Server]
	hs  *httptest.Server
}

func (s *swapControl) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.cur.Load().ServeHTTP(w, r) }

func newSwapControl(t *testing.T) *swapControl {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	s := &swapControl{}
	s.hs = httptest.NewUnstartedServer(s)
	s.swap(false)
	s.hs.Start()
	t.Cleanup(s.hs.Close)
	return s
}

// swap installs a fresh server that knows no nodes.
func (s *swapControl) swap(requireAuth bool) {
	s.cur.Store(&testcontrol.Server{DERPMap: deadDERP(), RequireAuth: requireAuth, HTTPTestServer: s.hs})
}

// cachingControl is a swapControl whose first server lets nodes cache their
// network map (as the lab policy does), so a restart can come up from cache.
func cachingControl(t *testing.T) *swapControl {
	s := newSwapControl(t)
	caps := tailcfg.NodeCapMap{tailcfg.NodeAttrCacheNetworkMaps: nil}
	s.cur.Store(&testcontrol.Server{DERPMap: deadDERP(), HTTPTestServer: s.hs, DefaultNodeCapabilities: &caps})
	return s
}

// A removed node whose restart is satisfied by its cached network map is
// still told: the coordinator's login request closes it (LoggedOut), and its
// identity stays. Found in the lab (R12) after the first fix.
func TestRemovedNodeWithCachedMap(t *testing.T) {
	c := cachingControl(t)
	dir := t.TempDir()
	n, err := startFor(t, dir, c.hs.URL, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // let the map land in the cache
	n.Close()
	c.swap(true)
	// The node's own watchers live as long as Start's ctx, so it must outlive the call.
	n, err = Start(t.Context(), Config{Dir: dir, Hostname: "dev", JoinTimeout: 30 * time.Second})
	switch {
	case errors.Is(err, ErrLoggedOut):
		t.Log("restart refused before coming up (no cached map used)")
	case err != nil:
		t.Fatalf("want ErrLoggedOut or a node that is then logged out, got %v", err)
	default:
		t.Log("restart came up from the cached map; waiting for the coordinator's answer")
		select {
		case <-n.LoggedOut:
		case <-time.After(30 * time.Second):
			n.Close()
			t.Fatal("a removed node stayed up on its cached map")
		}
	}
	stateKept(t, dir)
}

// A joined node that the coordinator later asks to log in (removed or
// expired) keeps its identity: ErrLoggedOut, never a wipe. Checked with the
// joined marker and without it (a device set up before the marker existed,
// or one that died between registration and writing the marker).
func TestRemovedNodeKeepsIdentity(t *testing.T) {
	for _, marker := range []bool{true, false} {
		t.Run(fmt.Sprintf("marker=%v", marker), func(t *testing.T) {
			c := newSwapControl(t)
			dir := t.TempDir()
			n, err := startFor(t, dir, c.hs.URL, 20*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			n.Close()
			if !marker {
				if err := os.Remove(filepath.Join(dir, joinedFile)); err != nil {
					t.Fatal(err)
				}
			}
			c.swap(true) // the coordinator no longer knows this node
			t0 := time.Now()
			_, err = startFor(t, dir, "", 30*time.Second)
			if !errors.Is(err, ErrLoggedOut) {
				t.Fatalf("want ErrLoggedOut, got %v", err)
			}
			if d := time.Since(t0); d > 15*time.Second {
				t.Errorf("took %s; must fail fast", d)
			}
			stateKept(t, dir)
			if neverJoined(dir) {
				t.Error("a registered identity was judged never-joined")
			}
		})
	}
}

// neverJoined needs positive proof; every ambiguous case keeps the identity.
func TestNeverJoinedNeedsProof(t *testing.T) {
	c := testControl(t, true)
	half := t.TempDir()
	if _, err := startFor(t, half, c.HTTPTestServer.URL, 3*time.Second); err == nil {
		t.Fatal("join without login must not succeed")
	}
	if !neverJoined(half) {
		t.Fatal("real interrupted join: want never-joined")
	}
	state, _ := os.ReadFile(filepath.Join(half, "tsnet", "tailscaled.state"))
	mk := func(t *testing.T, stateBody []byte) string {
		d := t.TempDir()
		os.MkdirAll(filepath.Join(d, "tsnet"), 0o700)
		if stateBody != nil {
			os.WriteFile(filepath.Join(d, "tsnet", "tailscaled.state"), stateBody, 0o600)
		}
		return d
	}
	cases := map[string]func(t *testing.T) string{
		"joined marker": func(t *testing.T) string { d := mk(t, state); markJoined(d); return d },
		"marker unreadable": func(t *testing.T) string {
			d := mk(t, state)
			os.Symlink(joinedFile, filepath.Join(d, joinedFile)) // stat fails with a loop, not "absent"
			return d
		},
		"no state file":    func(t *testing.T) string { return mk(t, nil) },
		"corrupt state":    func(t *testing.T) string { return mk(t, []byte("{not json")) },
		"null state":       func(t *testing.T) string { return mk(t, []byte("null")) },
		"unknown format":   func(t *testing.T) string { return mk(t, []byte(`{"other":"eA=="}`)) },
		"corrupt profiles": func(t *testing.T) string { return mk(t, []byte(`{"_machinekey":"eA==","_profiles":"eA=="}`)) },
		"registered profile": func(t *testing.T) string {
			return mk(t, []byte(`{"_machinekey":"eA==","_profiles":"eyJhIjp7Ik5vZGVJRCI6Im4xIn19"}`)) // {"a":{"NodeID":"n1"}}
		},
		"profile before node ID": func(t *testing.T) string {
			return mk(t, []byte(`{"_machinekey":"eA==","_profiles":"eyJhIjp7fX0="}`)) // {"a":{}}: identity persisted, netmap not yet seen
		},
		"null profiles":       func(t *testing.T) string { return mk(t, []byte(`{"_machinekey":"eA==","_profiles":"bnVsbA=="}`)) },
		"unknown record":      func(t *testing.T) string { return mk(t, []byte(`{"_machinekey":"eA==","profile-1":"eA=="}`)) },
		"empty machine key":   func(t *testing.T) string { return mk(t, []byte(`{"_machinekey":""}`)) },
		"missing machine key": func(t *testing.T) string { return mk(t, []byte(`{}`)) },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			if neverJoined(setup(t)) {
				t.Errorf("%s: judged never-joined; ambiguous or joined state must be kept", name)
			}
		})
	}
}

// Login watcher: only a keyless restart may be cut short, and only the
// coordinator's login request (the recorded cancel cause) means ErrNeedsKey.
func TestLoginWatcherScope(t *testing.T) {
	c := testControl(t, true)
	t.Run("interactive first join is not cut short", func(t *testing.T) {
		t0 := time.Now()
		_, err := startFor(t, t.TempDir(), c.HTTPTestServer.URL, 3*time.Second)
		if err == nil || errors.Is(err, ErrNeedsKey) || errors.Is(err, ErrLoggedOut) {
			t.Fatalf("want a plain join timeout, got %v", err)
		}
		if d := time.Since(t0); d < 2500*time.Millisecond {
			t.Errorf("ended after %s; a first sign-in must wait for its timeout", d)
		}
	})
	half := t.TempDir()
	startFor(t, half, c.HTTPTestServer.URL, 3*time.Second)
	t.Run("a caller cancel is not a login request", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := Start(ctx, Config{Dir: half, Hostname: "dev", JoinTimeout: 10 * time.Second})
		if err == nil || errors.Is(err, ErrNeedsKey) {
			t.Fatalf("want a cancel error, got %v", err)
		}
		stateKept(t, half)
	})
	t.Run("a key in the environment is not a keyless restart", func(t *testing.T) {
		t.Setenv("TS_AUTHKEY", "not-a-real-key")
		n, err := startFor(t, half, "", 3*time.Second)
		if n != nil {
			n.Close()
		}
		if errors.Is(err, ErrNeedsKey) || errors.Is(err, ErrLoggedOut) {
			t.Fatalf("a keyed join was classified as a restart: %v", err)
		}
		stateKept(t, half)
	})
}

// A wipe that cannot remove the node key keeps the coordinator and marker,
// and a second call finishes the job.
func TestForgetStateFailureIsRetryable(t *testing.T) {
	dir := t.TempDir()
	saveControl(dir, "http://127.0.0.1:1")
	os.MkdirAll(filepath.Join(dir, "tsnet"), 0o700)
	os.WriteFile(filepath.Join(dir, "tsnet", "tailscaled.state"), []byte("{}"), 0o600)
	markJoined(dir)
	removeAll = func(string) error { return errors.New("injected: device busy") }
	err := ForgetState(dir)
	removeAll = os.RemoveAll
	if err == nil {
		t.Fatal("a failed wipe must return an error")
	}
	if loadControl(dir) == "" || !hasJoined(dir) {
		t.Fatal("a failed wipe dropped the coordinator or marker of the identity still on disk")
	}
	if err := ForgetState(dir); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tsnet")); !os.IsNotExist(err) || loadControl(dir) != "" || hasJoined(dir) {
		t.Error("retry did not finish the wipe")
	}
}

func TestRestartRefusesOtherCoordinator(t *testing.T) {
	c := testControl(t, false)
	dir := t.TempDir()
	n, err := startFor(t, dir, c.HTTPTestServer.URL, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	n.Close()
	_, err = startFor(t, dir, "http://127.0.0.1:1", 5*time.Second)
	if !errors.Is(err, ErrControlMismatch) {
		t.Fatalf("want ErrControlMismatch, got %v", err)
	}
	if loadControl(dir) != c.HTTPTestServer.URL {
		t.Error("saved coordinator was overwritten")
	}
	stateKept(t, dir)
}

func TestOutageKeepsIdentity(t *testing.T) {
	c := testControl(t, false)
	dir := t.TempDir()
	n, err := startFor(t, dir, c.HTTPTestServer.URL, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	n.Close()
	c.HTTPTestServer.Close() // coordinator gone
	n, err = startFor(t, dir, "", 4*time.Second)
	if n != nil {
		n.Close()
	}
	if errors.Is(err, ErrNeedsKey) || errors.Is(err, ErrLoggedOut) {
		t.Fatalf("an outage must not look like a logout: %v", err)
	}
	stateKept(t, dir)
}

func TestForgetState(t *testing.T) {
	dir := t.TempDir()
	saveControl(dir, "http://127.0.0.1:1")
	os.MkdirAll(filepath.Join(dir, "tsnet"), 0o700)
	os.WriteFile(filepath.Join(dir, "tsnet", "tailscaled.state"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte("{}\n"), 0o600)
	if err := markJoined(dir); err != nil {
		t.Fatal(err)
	}
	if err := ForgetState(dir); err != nil {
		t.Fatal(err)
	}
	if loadControl(dir) != "" || hasJoined(dir) {
		t.Error("control.url or joined marker kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "tsnet")); !os.IsNotExist(err) {
		t.Error("node state kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "events.jsonl")); err != nil {
		t.Error("event log must stay")
	}
	if err := ForgetState(dir); err != nil {
		t.Errorf("second wipe must be a no-op: %v", err)
	}
}

// Unreadable saved state is not absent: no new key is asked for over it.
func TestUnreadableStateNeverEnrols(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "tsnet"), 0o700)
	os.Symlink("tailscaled.state", filepath.Join(dir, "tsnet", "tailscaled.state")) // stat: loop, not absent
	called := false
	_, err := Start(t.Context(), Config{Dir: dir, Hostname: "dev", JoinTimeout: time.Second,
		Enroll: func(context.Context) (string, string, error) { called = true; return "", "", errors.New("no") }})
	if err == nil || called {
		t.Fatalf("unreadable state must stop the start before any enrolment (err=%v, enrolled=%v)", err, called)
	}
}

func TestForgetStateRefusesRoot(t *testing.T) {
	for _, d := range []string{"", "/", ".", "//"} {
		if err := ForgetState(d); err == nil {
			t.Errorf("ForgetState(%q) must refuse", d)
		}
	}
}

// An unreadable saved coordinator is not "none saved": the start stops
// instead of skipping the mismatch check.
func TestUnreadableControlStops(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "tsnet"), 0o700)
	os.WriteFile(filepath.Join(dir, "tsnet", "tailscaled.state"), []byte(`{"_machinekey":"eA=="}`), 0o600)
	os.Symlink("control.url", filepath.Join(dir, "control.url"))
	_, err := Start(t.Context(), Config{Dir: dir, Hostname: "dev", ControlURL: "http://127.0.0.1:1", JoinTimeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "saved coordinator") {
		t.Fatalf("want a saved-coordinator read error, got %v", err)
	}
}

// The other side of the cached-map rule: through a coordinator outage a
// cached restart is never taken for a removal (R6 checks the same in the lab).
func TestCachedRestartThroughOutageStaysUp(t *testing.T) {
	c := cachingControl(t)
	dir := t.TempDir()
	n, err := startFor(t, dir, c.hs.URL, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	n.Close()
	c.hs.Close() // coordinator gone
	n, err = Start(t.Context(), Config{Dir: dir, Hostname: "dev", JoinTimeout: 15 * time.Second})
	if err != nil {
		if errors.Is(err, ErrLoggedOut) || errors.Is(err, ErrNeedsKey) {
			t.Fatalf("an outage looked like a removal: %v", err)
		}
		t.Skipf("restart did not come up from cache here (%v); TestOutageKeepsIdentity covers the identity", err)
	}
	defer n.Close()
	select {
	case <-n.LoggedOut:
		t.Fatal("an outage logged the node out")
	case <-time.After(3*logoutEvery + time.Second):
	}
	stateKept(t, dir)
}
