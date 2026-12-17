//go:build linux || android

package vpqn

import (
	"fmt"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
)

// openTunFD wraps an existing OS TUN file descriptor (e.g. Android
// VpnService.Builder.establish().detachFd()) as a wireguard-go tun.Device
// without opening a netlink socket (which Android 11+ SELinux blocks).
// Ownership of fd transfers to the returned Device; on error, fd (>0) is closed.
func openTunFD(fd int, mtu int) (tun.Device, string, error) {
	if fd <= 0 {
		return nil, "", fmt.Errorf("vpqn: invalid tun fd %d", fd)
	}
	if mtu <= 0 {
		mtu = DefaultTunMTU
	}
	// wireguard-go owns fd from this call onward and closes it on error.
	dev, name, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return nil, "", fmt.Errorf("vpqn: attach tun fd %d: %w", fd, err)
	}
	return wrapTunWithMTUFallback(dev, mtu), name, nil
}

// CloseRawFD closes a detached OS file descriptor (>0) safely.
func CloseRawFD(fd int) {
	if fd > 0 {
		_ = unix.Close(fd)
	}
}
