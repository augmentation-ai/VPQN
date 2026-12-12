package vpqn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/logpolicy"
	"tailscale.com/types/key"
)

func TestHealthOf(t *testing.T) {
	peer := func(online, exit bool) *ipnstate.PeerStatus {
		return &ipnstate.PeerStatus{HostName: "p", Online: online, ExitNode: exit}
	}
	k1, k2 := key.NewNode().Public(), key.NewNode().Public()
	ok := &ipnstate.Status{BackendState: "Running", Self: &ipnstate.PeerStatus{Online: true, Relay: "vpqn-lab"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{k1: peer(true, true), k2: peer(false, false)}}
	h := HealthOf(ok)
	if !h.Healthy || h.PeersOnline != 1 || h.ExitNode != "p" || !h.Control {
		t.Errorf("healthy: %+v", h)
	}
	// Coordinator down alone is still healthy: existing paths hold.
	ok.Self.Online = false
	if h := HealthOf(ok); !h.Healthy || h.Control {
		t.Errorf("control down: %+v", h)
	}
	if h := HealthOf(&ipnstate.Status{BackendState: "Running", Self: &ipnstate.PeerStatus{}}); h.Healthy || h.Why != "no relay reachable" {
		t.Errorf("no relay: %+v", h)
	}
	if h := HealthOf(&ipnstate.Status{BackendState: "NeedsLogin", Self: &ipnstate.PeerStatus{Relay: "x"}}); h.Healthy {
		t.Errorf("needs login: %+v", h)
	}
	if h := HealthOf(nil); h.Healthy || h.StatusPill != "VPQN · Disconnected" || h.ConnectionMode != "disconnected" {
		t.Errorf("nil status: %+v", h)
	}
}

func TestHealthStatusPill(t *testing.T) {
	k1, k2 := key.NewNode().Public(), key.NewNode().Public()
	directPQ := &ipnstate.Status{
		BackendState: "Running",
		Self:         &ipnstate.PeerStatus{Online: true, Relay: "relay1"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			k1: {HostName: "peer-a", Online: true, CurAddr: "198.51.100.2:41641", Protocol: ipnstate.ProtocolWireGuardV1TSPQHybridV1},
			k2: {HostName: "peer-b", Online: true, Relay: "relay1"},
		},
	}
	h := HealthOf(directPQ)
	if h.StatusPill != "VPQN · Direct P2P (Post-Quantum)" || h.ConnectionMode != "direct" || h.DirectPeers != 1 || h.RelayedPeers != 1 || h.PQPeers != 1 {
		t.Fatalf("direct PQ pill mismatch: %+v", h)
	}

	directClassical := &ipnstate.Status{
		BackendState: "Running",
		Self:         &ipnstate.PeerStatus{Online: true, Relay: "relay1"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			k1: {HostName: "peer-a", Online: true, CurAddr: "198.51.100.2:41641", Protocol: "wireguard-v1"},
		},
	}
	h = HealthOf(directClassical)
	if h.StatusPill != "VPQN · Direct P2P (Encrypted)" || h.ConnectionMode != "direct" || h.PQPeers != 0 {
		t.Fatalf("direct classical pill mismatch: %+v", h)
	}

	relayed := &ipnstate.Status{
		BackendState: "Running",
		Self:         &ipnstate.PeerStatus{Online: true, Relay: "relay1"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			k1: {HostName: "peer-a", Online: true, Relay: "yyz"},
		},
	}
	h = HealthOf(relayed)
	if h.StatusPill != "VPQN · Relayed (yyz)" || h.ConnectionMode != "relayed" || h.RelayedPeers != 1 {
		t.Fatalf("relayed pill mismatch: %+v", h)
	}

	selfOnly := &ipnstate.Status{
		BackendState: "Running",
		Self:         &ipnstate.PeerStatus{Online: true, Relay: "relay1"},
	}
	h = HealthOf(selfOnly)
	if h.StatusPill != "VPQN · Connected" || h.ConnectionMode != "connected" {
		t.Fatalf("self-only pill mismatch: %+v", h)
	}

	starting := &ipnstate.Status{BackendState: "Starting", Self: &ipnstate.PeerStatus{}}
	h = HealthOf(starting)
	if h.StatusPill != "VPQN · Connecting…" || h.ConnectionMode != "connecting" {
		t.Fatalf("starting pill mismatch: %+v", h)
	}

	stopped := &ipnstate.Status{BackendState: "Stopped", Self: &ipnstate.PeerStatus{}}
	h = HealthOf(stopped)
	if h.StatusPill != "VPQN · Disconnected" || h.ConnectionMode != "disconnected" {
		t.Fatalf("stopped pill mismatch: %+v", h)
	}
}

func TestHealPolicyBackoff(t *testing.T) {
	p := &healPolicy{base: 10 * time.Second, max: 40 * time.Second}
	t0 := time.Unix(0, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	if p.observe(false, at(0)) {
		t.Fatal("healed on a single bad sample")
	}
	if !p.observe(false, at(5)) {
		t.Fatal("no heal after two bad samples")
	}
	var heals []int
	for s := 10; s <= 200; s += 5 {
		if p.observe(false, at(s)) {
			heals = append(heals, s)
		}
	}
	// Waits after the first heal at 5: 10, 20, 40, 40, ... -> 15, 35, 75, 115, 155, 195.
	want := []int{15, 35, 75, 115, 155, 195}
	if len(heals) != len(want) {
		t.Fatalf("heals at %v, want %v", heals, want)
	}
	for i := range want {
		if heals[i] != want[i] {
			t.Fatalf("heals at %v, want %v", heals, want)
		}
	}
	// Recovery resets everything.
	p.observe(true, at(201))
	if p.bad != 0 || p.wait != 0 {
		t.Fatalf("recovery did not reset: %+v", p)
	}
	// After recovery, a new problem heals at the base backoff again, not at 40 s.
	if p.observe(false, at(300)) || !p.observe(false, at(301)) {
		t.Fatal("new problem after recovery not healed")
	}
	if p.observe(false, at(310)) || !p.observe(false, at(311)) {
		t.Fatal("backoff after recovery should restart at the base (10 s)")
	}
}

// A node with no coordinator given and none saved must refuse to start, never
// fall back to a default third-party coordinator. A saved one is reused.
func TestStartFailsClosedWithoutControl(t *testing.T) {
	dir := t.TempDir()
	_, err := Start(t.Context(), Config{Dir: dir, Hostname: "x"})
	if err == nil || !strings.Contains(err.Error(), "no coordination server") {
		t.Fatalf("want fail-closed error, got %v", err)
	}
	saveControl(dir, "http://127.0.0.1:1") // nothing listens: the join fails, but against the test endpoint
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err = Start(ctx, Config{Dir: dir, Hostname: "x", JoinTimeout: 2 * time.Second})
	if err == nil || strings.Contains(err.Error(), "no coordination server") {
		t.Fatalf("saved control URL not used: %v", err)
	}
	if loadControl(dir) != "http://127.0.0.1:1" {
		t.Fatal("saved control URL lost")
	}
}

// An Android app has no HOME, runs in "/", and cannot write the default temp
// dir. Tailscale's log-state lookup then panicked the whole app (found on a
// real Pixel 7). The node must keep its log state in its own Dir.
func TestStartWithoutHomeOrTemp(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("TMPDIR", "/nonexistent-vpqn-tmp")
	t.Setenv("TS_LOGS_DIR", "")
	t.Setenv("STATE_DIRECTORY", "")
	t.Chdir("/")
	saveControl(dir, "http://127.0.0.1:1")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err := Start(ctx, Config{Dir: dir, Hostname: "x", JoinTimeout: 2 * time.Second})
	if err == nil {
		t.Fatal("join against a dead server must fail")
	}
	// On Linux, Tailscale's own fallbacks (system state dir, cache dir) could
	// hide the Android panic; prove the node's own directory was used.
	if got := logpolicy.LogsDir(t.Logf); got != filepath.Join(dir, "tslogs") {
		t.Fatalf("Tailscale logs dir = %q, want the node's own %q", got, filepath.Join(dir, "tslogs"))
	}
}

// The logs directory follows a live directory: an embedder's own stays; one
// that has gone (the first node's data deleted) moves to the current node.
func TestLogsDirFollowsLiveDir(t *testing.T) {
	t.Setenv("TS_LOGS_DIR", "")
	a, b := t.TempDir(), t.TempDir()
	if err := processEnv(a); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("TS_LOGS_DIR"); got != filepath.Join(a, "tslogs") {
		t.Fatalf("first node: %q", got)
	}
	if err := processEnv(b); err != nil || os.Getenv("TS_LOGS_DIR") != filepath.Join(a, "tslogs") {
		t.Fatalf("a live logs dir must stay: %q %v", os.Getenv("TS_LOGS_DIR"), err)
	}
	os.RemoveAll(a)
	if err := processEnv(b); err != nil || os.Getenv("TS_LOGS_DIR") != filepath.Join(b, "tslogs") {
		t.Fatalf("a gone logs dir must move: %q %v", os.Getenv("TS_LOGS_DIR"), err)
	}
	own := t.TempDir()
	t.Setenv("TS_LOGS_DIR", own)
	if err := processEnv(b); err != nil || os.Getenv("TS_LOGS_DIR") != own {
		t.Fatalf("the embedder's own logs dir must stay: %q %v", os.Getenv("TS_LOGS_DIR"), err)
	}
}
