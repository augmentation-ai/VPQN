package vpqn

import (
	"os"
	"sync"

	"github.com/tailscale/wireguard-go/tun"
)

// DefaultTunMTU is the conservative overlay MTU used when Android VpnService
// establishes tun0 or when SIOCGIFMTU is unavailable under mobile SELinux.
const DefaultTunMTU = 1280

type mtuFallbackTun struct {
	tun.Device
	fallbackMTU int
	closeOnce   sync.Once
	closeErr    error
}

func wrapTunWithMTUFallback(dev tun.Device, fallbackMTU int) tun.Device {
	if dev == nil {
		return nil
	}
	if fallbackMTU <= 0 {
		fallbackMTU = DefaultTunMTU
	}
	return &mtuFallbackTun{
		Device:      dev,
		fallbackMTU: fallbackMTU,
	}
}

func (t *mtuFallbackTun) MTU() (int, error) {
	if m, err := t.Device.MTU(); err == nil && m > 0 {
		return m, nil
	}
	return t.fallbackMTU, nil
}

func (t *mtuFallbackTun) Close() error {
	t.closeOnce.Do(func() {
		t.closeErr = t.Device.Close()
	})
	return t.closeErr
}

// File forwards to the underlying tun.Device when present.
func (t *mtuFallbackTun) File() *os.File {
	return t.Device.File()
}
