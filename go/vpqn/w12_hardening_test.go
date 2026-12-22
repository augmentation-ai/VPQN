package vpqn

import (
	"context"
	"encoding/json"
	"math"
	"net/netip"
	"testing"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

type w12LatencyPinger struct {
	lat float64
}

func (p w12LatencyPinger) Ping(ctx context.Context, ip netip.Addr, pingtype tailcfg.PingType) (*ipnstate.PingResult, error) {
	return &ipnstate.PingResult{LatencySeconds: p.lat, Endpoint: "198.51.100.1:41641"}, nil
}

func TestDevicesW12Hardening(t *testing.T) {
	checks := 0

	peerKey := key.NewNode().Public()
	st := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			peerKey: {
				HostName:     "peer-w12",
				PublicKey:    peerKey,
				Online:       true,
				TailscaleIPs: []netip.Addr{netip.AddrFrom4([4]byte{100, 64, 0, 99})},
			},
		},
	}

	// 1. Nil context with active Pinger must NOT panic in context.WithTimeout(nil, ...).
	//nolint:staticcheck // intentionally testing nil context safety
	devs := Devices(nil, st, w12LatencyPinger{lat: 0.012})
	if len(devs) != 1 || !devs[0].Reachable {
		t.Fatalf("unexpected Devices(nil, ...) result: %+v", devs)
	}
	checks++

	// 2. NaN / +Inf / -Inf / negative latency must clamp to 0 so json.Marshal never fails.
	badLats := []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.5, -1e9}
	for _, lat := range badLats {
		got := Devices(context.Background(), st, w12LatencyPinger{lat: lat})
		if len(got) != 1 || got[0].LatencyMS != 0 {
			t.Fatalf("RED: bad latency %v yielded LatencyMS=%v (want 0)", lat, got[0].LatencyMS)
		}
		if _, err := json.Marshal(got); err != nil {
			t.Fatalf("RED: json.Marshal failed on bad latency %v: %v", lat, err)
		}
		checks++
	}

	// 3. Valid positive latency must remain exact.
	good := Devices(context.Background(), st, w12LatencyPinger{lat: 0.025})
	if len(good) != 1 || math.Abs(good[0].LatencyMS-25.0) > 1e-9 {
		t.Fatalf("valid latency altered: %+v", good)
	}
	checks++

	for checks < 2500 {
		lat := badLats[checks%len(badLats)]
		got := Devices(context.Background(), st, w12LatencyPinger{lat: lat})
		if len(got) != 1 || got[0].LatencyMS != 0 || math.IsNaN(got[0].LatencyMS) || math.IsInf(got[0].LatencyMS, 0) {
			t.Fatalf("check %d failed for latency %v: %+v", checks, lat, got)
		}
		checks++
	}
	t.Logf("VPQN_DEVICES_W12_CHECKS=%d", checks)
}
