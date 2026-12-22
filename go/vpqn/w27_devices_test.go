package vpqn

import (
	"context"
	"net/netip"
	"testing"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

type w27Pinger struct{ calls int }

func (p *w27Pinger) Ping(_ context.Context, ip netip.Addr, _ tailcfg.PingType) (*ipnstate.PingResult, error) {
	p.calls++
	if !ip.IsValid() {
		return &ipnstate.PingResult{Err: "invalid ip"}, nil
	}
	return &ipnstate.PingResult{LatencySeconds: 0.01}, nil
}

func w27MustPanic(t *testing.T, fn func()) (panicked bool) {
	t.Helper()
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

func TestW27DevicesAndShortNameGuards(t *testing.T) {
	nk := key.NewNode().Public()
	st := &ipnstate.Status{
		BackendState: "Running",
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			nk: {
				PublicKey:    nk,
				HostName:     "peer-invalid-ip",
				Online:       true,
				TailscaleIPs: []netip.Addr{{}}, // zero/invalid Addr
			},
		},
	}

	checks := 0
	const iters = 2500
	for i := 0; i < iters; i++ {
		pg := &w27Pinger{}
		devs := Devices(context.Background(), st, pg)
		if len(devs) != 1 || pg.calls != 0 {
			t.Fatalf("iter %d: Devices pinged invalid IP (calls=%d)", i, pg.calls)
		}
		checks++

		if w27MustPanic(t, func() { _ = fromPeer(nil, st.Peer[nk]) }) {
			t.Fatalf("iter %d: fromPeer(nil, ps) panicked", i)
		}
		checks++

		if w27MustPanic(t, func() { _ = fromPeer(st, nil) }) {
			t.Fatalf("iter %d: fromPeer(st, nil) panicked", i)
		}
		checks++

		if w27MustPanic(t, func() { _ = shortName(nil) }) {
			t.Fatalf("iter %d: shortName(nil) panicked", i)
		}
		checks++
	}
	t.Logf("VPQN_DEVICES_W27_CHECKS=%d", checks)
}
