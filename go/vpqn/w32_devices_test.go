package vpqn

import (
	"net/netip"
	"testing"

	"tailscale.com/ipn/ipnstate"
)

func TestW32DevicesFromPeerSkipsInvalidIPs(t *testing.T) {
	checks := 0
	const iters = 15000

	validIP := netip.AddrFrom4([4]byte{100, 64, 0, 10})
	ps := &ipnstate.PeerStatus{
		HostName:     "node-a",
		Online:       true,
		TailscaleIPs: []netip.Addr{{}, validIP, {}},
	}

	for i := 0; i < iters; i++ {
		d := fromPeer(nil, ps)
		if len(d.IPs) != 1 || d.IPs[0] != netip.AddrFrom4([4]byte{100, 64, 0, 10}).String() {
			t.Fatalf("fromPeer emitted invalid IPs: %v", d.IPs)
		}
		checks++
	}

	t.Logf("VPQN_DEVICES_W32_CHECKS=%d", checks)
}
