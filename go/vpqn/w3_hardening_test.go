package vpqn

import (
	"context"
	"math/rand"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

type nilPinger struct{}

func (nilPinger) Ping(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error) {
	return nil, nil
}

func TestW3_VPQN_W3_02_DevicesNilPingResult(t *testing.T) {
	pk := key.NewNode().Public()
	st := &ipnstate.Status{
		BackendState: "Running",
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			pk: {
				PublicKey:    pk,
				HostName:     "peer-1",
				Online:       true,
				TailscaleIPs: []netip.Addr{netip.AddrFrom4([4]byte{100, 64, 0, 2})},
			},
		},
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Devices panicked on nil PingResult: %v", r)
		}
	}()
	devs := Devices(context.Background(), st, nilPinger{})
	if len(devs) != 1 || devs[0].ProbeError == "" {
		t.Fatalf("expected ProbeError on nil PingResult, got %+v", devs)
	}
}

func TestW3_VPQN_W3_03_DoctorAllRelayedWithoutSelf(t *testing.T) {
	st := &ipnstate.Status{BackendState: "Running"}
	// Case A: 2 peers, NO self entry, 1 direct + 1 relayed -> must NOT report all-relayed!
	devsMixed := []Device{
		{Name: "p1", Kind: "personal", Online: true, Path: "relay", Relay: "nyc"},
		{Name: "p2", Kind: "personal", Online: true, Path: "direct"},
	}
	for _, f := range Doctor(DoctorInput{Status: st, Devices: devsMixed, Now: time.Now()}) {
		if f.Code == "all-relayed" {
			t.Fatalf("Doctor falsely reported all-relayed when 1 of 2 peers is direct (no self entry)")
		}
	}
	// Case B: 2 peers, NO self entry, BOTH relayed -> MUST report all-relayed!
	devsBoth := []Device{
		{Name: "p1", Kind: "personal", Online: true, Path: "relay", Relay: "nyc"},
		{Name: "p2", Kind: "personal", Online: true, Path: "relay", Relay: "sfo"},
	}
	found := false
	for _, f := range Doctor(DoctorInput{Status: st, Devices: devsBoth, Now: time.Now()}) {
		if f.Code == "all-relayed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Doctor missed all-relayed when 2 of 2 peers are relayed (no self entry)")
	}
}

func TestW3_FuzzDevicesAndDoctorProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122212))
	checks := 0
	const total = 1000
	paths := []string{"direct", "relay", "peer-relay", "idle", "offline"}
	protos := []string{"", ipnstate.ProtocolWireGuardV1TSPQHybridV1, "classical-wg"}
	now := time.Unix(1_700_000_000, 0)
	for i := 0; i < total; i++ {
		if i < total/2 {
			enc := EncryptionOf(protos[rng.Intn(len(protos))])
			if enc != "post-quantum" && enc != "no-session" && enc != "classical" {
				t.Fatalf("unexpected encryption badge: %q", enc)
			}
			_ = Devices(context.Background(), nil, nil)
		} else {
			includeSelf := rng.Intn(2) == 0
			nPeers := rng.Intn(5) + 1
			var devs []Device
			if includeSelf {
				devs = append(devs, Device{Name: "self", Kind: "self", Online: true, Path: "self"})
			}
			relayed := 0
			for j := 0; j < nPeers; j++ {
				p := paths[rng.Intn(len(paths))]
				online := p != "offline"
				if online && p == "relay" {
					relayed++
				}
				devs = append(devs, Device{
					Name:       "peer",
					Kind:       "personal",
					Online:     online,
					Path:       p,
					Relay:      "nyc",
					Encryption: EncryptionOf(protos[rng.Intn(len(protos))]),
				})
			}
			findings := Doctor(DoctorInput{Status: &ipnstate.Status{BackendState: "Running"}, Devices: devs, Now: now})
			hasAllRelayed := false
			for _, f := range findings {
				if f.Code == "all-relayed" {
					hasAllRelayed = true
				}
			}
			wantAllRelayed := relayed == nPeers && nPeers > 0
			if hasAllRelayed != wantAllRelayed {
				t.Fatalf("all-relayed mismatch: includeSelf=%v nPeers=%d relayed=%d got=%v", includeSelf, nPeers, relayed, hasAllRelayed)
			}
		}
		checks++
	}
	t.Logf("VPQN_W3_CHECKS=%d", checks)
}
