package mobile

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"tailscale.com/net/dnscache"
)

// SocketProtector is implemented by Android's VpnService so every VPQN
// underlay socket (WireGuard UDP, DERP TCP, control plane HTTPS, and bootstrap
// DNS) calls VpnService.protect(fd) and never loops back into tun0.
type SocketProtector interface {
	Protect(fd int) bool
}

var (
	protectMu     sync.RWMutex
	protector     SocketProtector
	bootstrapDNS  []netip.Addr
	bootstrapOnce sync.Once
)

var (
	cgnatPrefix     = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10)
	ipv4BroadcastIP = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

// SetSocketProtector registers (or clears, when nil) the OS socket protector.
// Call this BEFORE StartWithTun so initial control/DERP dials are protected.
func SetSocketProtector(p SocketProtector) {
	protectMu.Lock()
	protector = p
	protectMu.Unlock()
	if p == nil {
		setPlatformProtectFunc(nil)
	} else {
		setPlatformProtectFunc(protectFD)
	}
	refreshBootstrapResolver()
}

func protectFD(fd int) error {
	if fd < 0 {
		return errors.New("vpqn: invalid negative socket fd")
	}
	protectMu.RLock()
	p := protector
	protectMu.RUnlock()
	if p == nil {
		return nil
	}
	if !p.Protect(fd) {
		return errors.New("vpqn: VpnService.protect failed")
	}
	return nil
}

// SetBootstrapDNS sets the comma- or whitespace-separated underlying DNS server
// IPs (from Android's active Wi-Fi/cellular LinkProperties) used by VPQN's own
// control/DERP resolver so VPQN never deadlocks trying to resolve its own
// control plane through the Split-DNS server inside tun0.
// Overlay CGNAT (100.64.0.0/10) and loopback addresses are ignored.
func SetBootstrapDNS(serversCSV string) {
	parsed := parseBootstrapDNS(serversCSV)
	protectMu.Lock()
	bootstrapDNS = parsed
	protectMu.Unlock()
	refreshBootstrapResolver()
}

const (
	maxBootstrapDNS       = 16
	maxBootstrapDNSRawLen = 4096
)

func parseBootstrapDNS(raw string) []netip.Addr {
	if len(raw) > maxBootstrapDNSRawLen || strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[netip.Addr]struct{}, len(fields))
	out := make([]netip.Addr, 0, min(len(fields), maxBootstrapDNS))
	for _, f := range fields {
		if len(out) >= maxBootstrapDNS {
			break
		}
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		addr, err := netip.ParseAddr(f)
		if err != nil || addr.Zone() != "" {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			continue
		}
		if addr.Is4() && (cgnatPrefix.Contains(addr) || addr == ipv4BroadcastIP) {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}

func currentBootstrapTargets() ([]netip.Addr, bool) {
	protectMu.RLock()
	hasProtector := protector != nil
	servers := make([]netip.Addr, len(bootstrapDNS))
	copy(servers, bootstrapDNS)
	protectMu.RUnlock()
	if !hasProtector && len(servers) == 0 {
		return nil, false
	}
	// When the OS VPN tunnel is active, keep reliable underlay fallbacks behind
	// any Android-provided DNS servers so control/DERP resolution never deadlocks
	// if LinkProperties temporarily reports no DNS servers.
	if hasProtector {
		fallbacks := []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("9.9.9.9"),
		}
		seen := make(map[netip.Addr]struct{}, len(servers)+len(fallbacks))
		for _, s := range servers {
			seen[s] = struct{}{}
		}
		for _, fb := range fallbacks {
			if _, ok := seen[fb]; !ok {
				servers = append(servers, fb)
			}
		}
	}
	return servers, true
}

func refreshBootstrapResolver() {
	bootstrapOnce.Do(func() {
		dnscache.Get().Forward = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				if ctx == nil {
					ctx = context.Background()
				}
				targets, enabled := currentBootstrapTargets()
				if !enabled || len(targets) == 0 {
					var d net.Dialer
					return d.DialContext(ctx, network, address)
				}
				d := &net.Dialer{
					Timeout: 4 * time.Second,
					Control: func(netw, addr string, c syscall.RawConn) error {
						var pErr error
						if err := c.Control(func(fd uintptr) {
							pErr = protectFD(int(fd))
						}); err != nil {
							return err
						}
						return pErr
					},
				}
				var lastErr error
				for _, ip := range targets {
					target := net.JoinHostPort(ip.String(), "53")
					conn, err := d.DialContext(ctx, network, target)
					if err == nil {
						return conn, nil
					}
					lastErr = err
				}
				if lastErr == nil {
					lastErr = errors.New("vpqn: no bootstrap DNS server reachable")
				}
				return nil, lastErr
			},
		}
	})
}
