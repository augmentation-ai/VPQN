package vpqn

import (
	"os"
	"sync"

	"github.com/tailscale/wireguard-go/tun"
)

// DefaultTunMTU is the conservative overlay MTU used when Android VpnService
// establishes tun0 or when SIOCGIFMTU is unavailable under mobile SELinux.
const DefaultTunMTU = 1280

// MaxTunMTU is the maximum valid IP payload MTU accepted before falling back to DefaultTunMTU.
const MaxTunMTU = 65535

func normalizeTunMTU(mtu int) int {
	if mtu <= 0 || mtu > MaxTunMTU {
		return DefaultTunMTU
	}
	return mtu
}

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
	fallbackMTU = normalizeTunMTU(fallbackMTU)
	return &mtuFallbackTun{
		Device:      dev,
		fallbackMTU: fallbackMTU,
	}
}

func (t *mtuFallbackTun) MTU() (int, error) {
	if t == nil {
		return 0, os.ErrInvalid
	}
	if t.Device != nil {
		if m, err := t.Device.MTU(); err == nil && m > 0 && m <= MaxTunMTU {
			return m, nil
		}
	}
	return normalizeTunMTU(t.fallbackMTU), nil
}

func (t *mtuFallbackTun) Close() error {
	if t == nil || t.Device == nil {
		return nil
	}
	t.closeOnce.Do(func() {
		t.closeErr = t.Device.Close()
	})
	return t.closeErr
}

// File forwards to the underlying tun.Device when present.
func (t *mtuFallbackTun) File() *os.File {
	if t == nil || t.Device == nil {
		return nil
	}
	return t.Device.File()
}

func (t *mtuFallbackTun) Name() (string, error) {
	if t == nil || t.Device == nil {
		return "", os.ErrInvalid
	}
	return t.Device.Name()
}

func (t *mtuFallbackTun) BatchSize() int {
	if t == nil || t.Device == nil {
		return 0
	}
	return t.Device.BatchSize()
}

func (t *mtuFallbackTun) Events() <-chan tun.Event {
	if t == nil || t.Device == nil {
		return nil
	}
	return t.Device.Events()
}
