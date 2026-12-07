package vpqn

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

func TestEventLogDetectsTampering(t *testing.T) {
	p := filepath.Join(t.TempDir(), "events.jsonl")
	l, err := OpenEventLog(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"tv", "phone", "laptop"} {
		if _, err := l.Append(Event{Kind: "device-joined", Device: d, Key: "k-" + d}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := VerifyLog(p); err != nil || n != 3 {
		t.Fatalf("intact log: n=%d err=%v", n, err)
	}
	// Reopen continues the chain.
	l2, err := OpenEventLog(p)
	if err != nil {
		t.Fatal(err)
	}
	l2.Append(Event{Kind: "device-left", Device: "tv"})
	if n, err := VerifyLog(p); err != nil || n != 4 {
		t.Fatalf("after reopen: n=%d err=%v", n, err)
	}
	orig, _ := os.ReadFile(p)
	lines := strings.SplitAfter(strings.TrimSuffix(string(orig), "\n"), "\n")
	cases := map[string]string{
		"edit":          strings.Replace(string(orig), `"device":"phone"`, `"device":"phonX"`, 1),
		"delete":        lines[0] + lines[2] + lines[3] + "\n",
		"reorder":       lines[1] + lines[0] + lines[2] + lines[3] + "\n",
		"truncate-head": strings.Join(lines[1:], "") + "\n",
	}
	for name, body := range cases {
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := VerifyLog(p); err == nil {
			t.Errorf("%s: tampering not detected", name)
		}
		if _, err := OpenEventLog(p); err == nil {
			t.Errorf("%s: OpenEventLog accepted a tampered log", name)
		}
	}
}

func pqPair(t *testing.T, server, client PQMode, clientCurves []tls.CurveID) (tls.ConnectionState, error) {
	cert, err := NewNodeCert("node")
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	go func() {
		s := tls.Server(a, ServerConfig(cert, server))
		s.Handshake()
		s.Close()
	}()
	cfg := ClientConfig(client, Fingerprint(cert.Certificate[0]))
	if clientCurves != nil {
		cfg.CurvePreferences = clientCurves
	}
	c := tls.Client(b, cfg)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	err = c.Handshake()
	defer c.Close()
	return c.ConnectionState(), err
}

func TestPQHandshake(t *testing.T) {
	cs, err := pqPair(t, PQRequire, PQRequire, nil)
	if err != nil || !IsPQ(cs) || cs.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("require/require: err=%v curve=%v", err, cs.CurveID)
	}
	t.Log(Describe(cs))
	// A classical-only client is refused by a PQ-required server.
	_, err = pqPair(t, PQRequire, PQPrefer, []tls.CurveID{tls.X25519})
	t.Logf("classical client vs PQ-required server: %v", err)
	if err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatal("PQRequire server accepted a classical-only client")
	}
	// Prefer mode falls back to classical and says so.
	cs, err = pqPair(t, PQPrefer, PQPrefer, []tls.CurveID{tls.X25519})
	if err != nil || IsPQ(cs) || !strings.Contains(Describe(cs), "CLASSICAL FALLBACK") {
		t.Fatalf("prefer fallback: err=%v %s", err, Describe(cs))
	}
	// Prefer/prefer still picks PQ.
	if cs, err = pqPair(t, PQPrefer, PQPrefer, nil); err != nil || !IsPQ(cs) {
		t.Fatalf("prefer/prefer: err=%v curve=%v", err, cs.CurveID)
	}
}

func TestPQPinMismatch(t *testing.T) {
	cert, _ := NewNodeCert("node")
	a, b := net.Pipe()
	go func() { s := tls.Server(a, ServerConfig(cert, PQRequire)); s.Handshake(); s.Close() }()
	c := tls.Client(b, ClientConfig(PQRequire, strings.Repeat("0", 64)))
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("wrong pin accepted: %v", err)
	}
}

func TestDoctorRules(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	seen := now.Add(-3 * time.Hour)
	soon := now.Add(24 * time.Hour)
	devs := []Device{
		{Name: "me", Kind: "self", PublicKey: "k0"},
		{Name: "tv", Kind: "tv", Online: true, Path: "relay", Relay: "vpqn-lab", PublicKey: "k1", Reachable: true},
		{Name: "old-pc", Kind: "personal", LastSeen: &seen, PublicKey: "k2"},
		{Name: "stranger", Kind: "personal", Online: true, Path: "direct", ExitNode: true, Routes: []string{"10.0.0.0/8"}, PublicKey: "k9", KeyExpiry: &soon, Reachable: true},
		{Name: "printer", Kind: "home", Online: true, Path: "direct", ProbeError: "timeout", PublicKey: "k3"},
	}
	st := &ipnstate.Status{BackendState: "Running"}
	f := Doctor(DoctorInput{Status: st, Devices: devs, Known: map[string]bool{"k0": true, "k1": true, "k2": true, "k3": true}, Now: now})
	got := map[string]string{}
	for _, x := range f {
		got[x.Code+"/"+x.Device] = x.Severity
	}
	for _, want := range []string{"relayed/tv", "offline/old-pc", "unexpected-exit-node/stranger", "unexpected-routes/stranger", "new-device/stranger", "key-expiring/stranger", "unreachable/printer"} {
		if got[want] == "" {
			t.Errorf("missing finding %s; got %v", want, got)
		}
	}
	if f[0].Severity != "risk" {
		t.Errorf("risks must come first, got %v", f[0])
	}
	if _, bad := got["new-device/tv"]; bad {
		t.Error("known device flagged as new")
	}
	ok := Doctor(DoctorInput{Status: st, Devices: devs[:1], Now: now})
	if len(ok) != 1 || ok[0].Code != "ok" {
		t.Errorf("healthy network: %v", ok)
	}
	if d := Doctor(DoctorInput{Status: &ipnstate.Status{BackendState: "NeedsLogin"}, Devices: devs[:1], Now: now}); d[0].Code != "not-running" {
		t.Errorf("not running: %v", d)
	}
}

func TestDiff(t *testing.T) {
	a := []Device{{Name: "tv", PublicKey: "1", Path: "direct"}, {Name: "pc", PublicKey: "2", Path: "direct"}}
	b := []Device{{Name: "tv", PublicKey: "9", Path: "direct"}, {Name: "nas", PublicKey: "3"}}
	kinds := map[string]bool{}
	for _, e := range Diff(a, b) {
		kinds[e.Kind+"/"+e.Device] = true
	}
	for _, w := range []string{"key-changed/tv", "device-joined/nas", "device-left/pc"} {
		if !kinds[w] {
			t.Errorf("missing %s in %v", w, kinds)
		}
	}
}

func TestKindOf(t *testing.T) {
	for tags, want := range map[string]string{"tag:tv": "tv", "tag:home": "home", "tag:app": "app", "tag:x": "tagged", "": "personal"} {
		var ts []string
		if tags != "" {
			ts = []string{tags}
		}
		if got := kindOf(ts); got != want {
			t.Errorf("%q: %s want %s", tags, got, want)
		}
	}
}

func TestEncryptionBadge(t *testing.T) {
	for proto, want := range map[string]string{
		ipnstate.ProtocolWireGuardV1TSPQHybridV1: "post-quantum",
		ipnstate.ProtocolWireGuardV1:             "classical",
		"":                                       "no-session",
		"something-new":                          "classical", // unknown is never shown as post-quantum
	} {
		if got := EncryptionOf(proto); got != want {
			t.Errorf("%q: %s want %s", proto, got, want)
		}
	}
	now := time.Now()
	devs := []Device{
		{Name: "me", Kind: "self", PublicKey: "k0"},
		{Name: "old", Online: true, Path: "direct", Encryption: "classical", PublicKey: "k1"},
		{Name: "new", Online: true, Path: "direct", Encryption: "post-quantum", PublicKey: "k2"},
		{Name: "gone", Online: false, Encryption: "classical", PublicKey: "k3"},
		{Name: "gw", Kind: "exit", Online: true, Path: "direct", ExitNode: true, Encryption: "post-quantum", PublicKey: "k4"},
	}
	got := map[string]bool{}
	for _, f := range Doctor(DoctorInput{Status: &ipnstate.Status{BackendState: "Running"}, Devices: devs, Now: now}) {
		got[f.Code+"/"+f.Device] = true
	}
	if !got["classical-encryption/old"] {
		t.Errorf("classical peer not flagged: %v", got)
	}
	for _, no := range []string{"classical-encryption/new", "classical-encryption/gone", "unexpected-exit-node/gw"} {
		if got[no] {
			t.Errorf("unexpected %s: %v", no, got)
		}
	}
	if kindOf([]string{"tag:exit"}) != "exit" {
		t.Error("tag:exit kind")
	}
}

func TestDevicesEmptyAndNilSelfStatusDoesNotPanic(t *testing.T) {
	ctx := context.Background()
	if devs := Devices(ctx, nil, nil); len(devs) != 0 {
		t.Fatalf("nil status: got %d devices", len(devs))
	}
	if devs := Devices(ctx, &ipnstate.Status{}, nil); len(devs) != 0 {
		t.Fatalf("empty status: got %d devices", len(devs))
	}
	k1 := key.NewNode().Public()
	k2 := key.NewNode().Public()
	st := &ipnstate.Status{
		BackendState: "Running",
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			k1: {HostName: "zeta", PublicKey: k1, Online: true},
			k2: {HostName: "alpha", PublicKey: k2, Online: true},
		},
	}
	devs := Devices(ctx, st, nil)
	if len(devs) != 2 || devs[0].Name != "alpha" || devs[1].Name != "zeta" {
		t.Fatalf("nil-Self peer sorting failed: %+v", devs)
	}
}
