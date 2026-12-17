//go:build !linux && !android

package vpqn

import (
	"errors"

	"github.com/tailscale/wireguard-go/tun"
)

func openTunFD(fd int, mtu int) (tun.Device, string, error) {
	return nil, "", errors.New("vpqn: OS TUN fd mode is only supported on Linux and Android")
}

// CloseRawFD is a no-op on non-Linux/Android platforms.
func CloseRawFD(fd int) {}
