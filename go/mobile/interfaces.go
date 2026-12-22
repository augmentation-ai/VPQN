package mobile

import (
	"errors"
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

func safeInterfaceGetter(l InterfaceLister) func() ([]netmon.Interface, error) {
	return func() ([]netmon.Interface, error) {
		if l == nil {
			return nil, errors.New("mobile: nil interface lister")
		}
		return parseInterfaces(l.Interfaces())
	}
}

// SetInterfaceLister registers the app's lister. Call it once, before Start.
func SetInterfaceLister(l InterfaceLister) {
	netmon.RegisterInterfaceGetter(safeInterfaceGetter(l))
}

const (
	maxInterfacesRawBytes = 256 * 1024
	maxInterfaceNameLen   = 64
	maxInterfaceLines     = 1024
	maxInterfaceAddrs     = 64
	maxInterfaceMTU       = 65536
)

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseInterfaces(s string) ([]netmon.Interface, error) {
	if len(s) > maxInterfacesRawBytes {
		return nil, fmt.Errorf("interface list exceeds %d byte limit", maxInterfacesRawBytes)
	}
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > maxInterfaceLines {
		return nil, fmt.Errorf("too many interface lines (%d > %d)", len(lines), maxInterfaceLines)
	}
	var out []netmon.Interface
	for ln, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		head, addrs, _ := strings.Cut(line, "|")
		f := strings.Fields(head)
		if len(f) != 4 {
			return nil, fmt.Errorf("interface line %d: want 'name index mtu flags', got %q", ln+1, head)
		}
		if len(f[0]) > maxInterfaceNameLen {
			return nil, fmt.Errorf("interface line %d: interface name exceeds %d bytes", ln+1, maxInterfaceNameLen)
		}
		for i := 0; i < len(f[0]); i++ {
			if f[0][i] < 0x20 || f[0][i] == 0x7f {
				return nil, fmt.Errorf("interface line %d: invalid character in interface name", ln+1)
			}
		}
		if !isASCIIDigits(f[1]) || !isASCIIDigits(f[2]) {
			return nil, fmt.Errorf("interface line %d: bad index or mtu", ln+1)
		}
		idx, err1 := strconv.Atoi(f[1])
		mtu, err2 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil || idx < 0 || mtu <= 0 || mtu > maxInterfaceMTU {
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
		addrFields := strings.Fields(addrs)
		if len(addrFields) > maxInterfaceAddrs {
			return nil, fmt.Errorf("interface line %d: too many addresses (%d > %d)", ln+1, len(addrFields), maxInterfaceAddrs)
		}
		alt := []net.Addr{} // non-nil: netmon uses these instead of asking the OS
		for _, a := range addrFields {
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
