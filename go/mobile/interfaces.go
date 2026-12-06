package mobile

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"tailscale.com/net/netmon"
)

// InterfaceLister is implemented by the Android app. Android does not let
// apps read the interface list through netlink, so the app reads it with
// java.net.NetworkInterface and hands it over as text, one interface per line:
//
//	name index mtu flags | addr/prefix addr/prefix ...
//
// flags is any of the letters u (up), b (broadcast), l (loopback),
// p (point-to-point), m (multicast), or "-" for none. Example:
//
//	wlan0 30 1500 ubm | 192.0.2.20/24 fe80::1/64
type InterfaceLister interface {
	Interfaces() string
}

// SetInterfaceLister registers the app's lister. Call it once, before Start.
func SetInterfaceLister(l InterfaceLister) {
	netmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) {
		return parseInterfaces(l.Interfaces())
	})
}

func parseInterfaces(s string) ([]netmon.Interface, error) {
	var out []netmon.Interface
	for ln, line := range strings.Split(strings.TrimSpace(s), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		head, addrs, _ := strings.Cut(line, "|")
		f := strings.Fields(head)
		if len(f) != 4 {
			return nil, fmt.Errorf("interface line %d: want 'name index mtu flags', got %q", ln+1, head)
		}
		idx, err1 := strconv.Atoi(f[1])
		mtu, err2 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("interface line %d: bad index or mtu", ln+1)
		}
		ni := &net.Interface{Name: f[0], Index: idx, MTU: mtu}
		for _, c := range f[3] {
			switch c {
			case 'u':
				ni.Flags |= net.FlagUp | net.FlagRunning
			case 'b':
				ni.Flags |= net.FlagBroadcast
			case 'l':
				ni.Flags |= net.FlagLoopback
			case 'p':
				ni.Flags |= net.FlagPointToPoint
			case 'm':
				ni.Flags |= net.FlagMulticast
			case '-':
			default:
				return nil, fmt.Errorf("interface line %d: unknown flag %q", ln+1, c)
			}
		}
		alt := []net.Addr{} // non-nil: netmon uses these instead of asking the OS
		for _, a := range strings.Fields(addrs) {
			ip, ipn, err := net.ParseCIDR(a)
			if err != nil {
				return nil, fmt.Errorf("interface line %d: bad address %q", ln+1, a)
			}
			ipn.IP = ip
			alt = append(alt, ipn)
		}
		out = append(out, netmon.Interface{Interface: ni, AltAddrs: alt})
	}
	return out, nil
}
