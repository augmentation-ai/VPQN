//go:build !android

package mobile

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/augmentation-ai/vpqn/vpqn"
)

type fakeProtector struct {
	allow bool
	calls atomic.Int32
	last  atomic.Int32
}

func (f *fakeProtector) Protect(fd int) bool {
	f.calls.Add(1)
	f.last.Store(int32(fd))
	return f.allow
}

func TestSocketProtectorAndBootstrapDNS(t *testing.T) {
	t.Cleanup(func() {
		SetSocketProtector(nil)
		SetBootstrapDNS("")
	})

	fp := &fakeProtector{allow: true}
	SetSocketProtector(fp)
	if err := invokePlatformProtectForTest(42); err != nil {
		t.Fatalf("protect(42) failed: %v", err)
	}
	if fp.calls.Load() != 1 || fp.last.Load() != 42 {
		t.Fatalf("unexpected protector calls=%d last=%d", fp.calls.Load(), fp.last.Load())
	}

	// Protector denying an fd returns error.
	fpDeny := &fakeProtector{allow: false}
	SetSocketProtector(fpDeny)
	if err := invokePlatformProtectForTest(77); err == nil {
		t.Fatal("expected error when VpnService.protect returns false")
	}

	// Bootstrap DNS filters CGNAT (100.64.0.0/10), loopback, invalid, and duplicates.
	SetBootstrapDNS("100.64.0.1, 100.64.0.2, 127.0.0.1, ::1, not-an-ip, 192.0.2.1, 192.0.2.1, 198.51.100.1")
	targets, enabled := currentBootstrapTargets()
	if !enabled {
		t.Fatal("expected bootstrap resolver enabled")
	}
	var got []string
	for _, ip := range targets {
		got = append(got, ip.String())
	}
	joined := strings.Join(got, ",")
	if strings.Contains(joined, "100.64.0.1") || strings.Contains(joined, "100.64.0.2") || strings.Contains(joined, "127.0.0.1") {
		t.Fatalf("bootstrap DNS leaked overlay/loopback address: %v", got)
	}
	if len(got) < 2 || got[0] != "192.0.2.1" || got[1] != "198.51.100.1" {
		t.Fatalf("unexpected bootstrap DNS order: %v", got)
	}

	// Concurrent updates under -race must stay race-free.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				SetBootstrapDNS("192.0.2.1,100.64.0.1")
				_, _ = currentBootstrapTargets()
				_ = invokePlatformProtectForTest(99)
			}
		}()
	}
	wg.Wait()

	// Clearing protector & DNS disables custom targets.
	SetSocketProtector(nil)
	SetBootstrapDNS("")
	if targets, enabled := currentBootstrapTargets(); enabled || len(targets) != 0 {
		t.Fatalf("expected disabled bootstrap targets after clear, got enabled=%v targets=%v", enabled, targets)
	}
}

func TestStartWithTunValidationAndForwarding(t *testing.T) {
	var seenCfg vpqn.Config
	startNode = func(ctx context.Context, c vpqn.Config) (*vpqn.Node, error) {
		seenCfg = c
		return nil, context.Canceled
	}
	t.Cleanup(func() { startNode = vpqn.Start })

	// fd == 0 fails closed before invoking startNode.
	if err := StartWithTun(t.TempDir(), "", "", "x", "", 0, 1280); err == nil || !strings.Contains(err.Error(), "invalid tun fd") {
		t.Fatalf("fd=0: want invalid tun fd, got %v", err)
	}
	// fd < 0 runs userspace-only mode.
	_ = StartWithTun(t.TempDir(), "", "", "x", "", -1, 1280)
	if seenCfg.UseTunFD {
		t.Fatal("fd=-1 must not set UseTunFD")
	}
	// fd > 0 forwards UseTunFD, TunFD, TunMTU cleanly.
	_ = StartWithTun(t.TempDir(), "", "", "x", "", 19, 1280)
	if !seenCfg.UseTunFD || seenCfg.TunFD != 19 || seenCfg.TunMTU != 1280 {
		t.Fatalf("fd=19 config mismatch: %+v", seenCfg)
	}
	// SelfIP / TunActive / TunName when stopped are empty/false.
	if SelfIP() != "" || TunActive() || TunName() != "" {
		t.Fatalf("expected empty status when stopped, got ip=%q active=%v name=%q", SelfIP(), TunActive(), TunName())
	}
}
