package vpqn

import (
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tailscale/wireguard-go/tun"
)

type stubTunDevice struct {
	mtu      int
	mtuErr   error
	closes   atomic.Int32
	events   chan tun.Event
	closeErr error
}

func (s *stubTunDevice) File() *os.File                                          { return nil }
func (s *stubTunDevice) Read(slab []byte, packets []tun.ReadPacket) (int, error) { return 0, nil }
func (s *stubTunDevice) Write(b [][]byte, offset int) (int, error)               { return len(b), nil }
func (s *stubTunDevice) MTU() (int, error)                                       { return s.mtu, s.mtuErr }
func (s *stubTunDevice) Name() (string, error)                                   { return "tun0", nil }
func (s *stubTunDevice) Events() <-chan tun.Event                                { return s.events }
func (s *stubTunDevice) BatchSize() int                                          { return 1 }
func (s *stubTunDevice) Close() error {
	s.closes.Add(1)
	return s.closeErr
}

func TestWrapTunWithMTUFallback(t *testing.T) {
	// Normal MTU passes through.
	okDev := &stubTunDevice{mtu: 1420, events: make(chan tun.Event)}
	wrapped := wrapTunWithMTUFallback(okDev, 1280)
	if m, err := wrapped.MTU(); err != nil || m != 1420 {
		t.Fatalf("normal MTU: got (%d, %v), want (1420, nil)", m, err)
	}

	// SELinux / EACCES error falls back cleanly to configured MTU.
	errDev := &stubTunDevice{mtuErr: errors.New("permission denied"), events: make(chan tun.Event)}
	wrappedErr := wrapTunWithMTUFallback(errDev, 1280)
	if m, err := wrappedErr.MTU(); err != nil || m != 1280 {
		t.Fatalf("fallback MTU on error: got (%d, %v), want (1280, nil)", m, err)
	}

	// Zero fallback defaults to DefaultTunMTU (1280).
	zeroDev := &stubTunDevice{mtu: 0, events: make(chan tun.Event)}
	wrappedDef := wrapTunWithMTUFallback(zeroDev, 0)
	if m, err := wrappedDef.MTU(); err != nil || m != DefaultTunMTU {
		t.Fatalf("default fallback MTU: got (%d, %v), want (%d, nil)", m, err, DefaultTunMTU)
	}

	// Close is strictly idempotent (never double-closes underlying fd).
	_ = wrappedErr.Close()
	_ = wrappedErr.Close()
	if got := errDev.closes.Load(); got != 1 {
		t.Fatalf("Close called %d times, want 1", got)
	}
}

func TestOpenTunFDRejectsInvalidFDs(t *testing.T) {
	for _, fd := range []int{-1, 0} {
		if _, _, err := openTunFD(fd, 1280); err == nil || !strings.Contains(err.Error(), "invalid tun fd") {
			t.Fatalf("openTunFD(%d): want invalid tun fd error, got %v", fd, err)
		}
	}
}

func TestStartRejectsInvalidTunFDAndClosesPipeOnValidationError(t *testing.T) {
	dir := t.TempDir()
	// Invalid fd <= 0 fails closed before touching disk/network.
	if _, err := Start(t.Context(), Config{Dir: dir, Hostname: "x", UseTunFD: true, TunFD: 0}); err == nil || !strings.Contains(err.Error(), "invalid tun fd") {
		t.Fatalf("UseTunFD with fd=0: want invalid tun fd, got %v", err)
	}
	// Passing a real fd (pipe) with missing Hostname must close the fd cleanly (zero leak).
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	rawFD := int(r.Fd())
	// Duplicate fd so r.Close() does not double-close what Start owns.
	r2, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawFD
	_ = r.Close()
	dupFD := int(r2.Fd())
	// Detach by preventing GC finalizer double-close using a raw dup via Start error test.
	_, err = Start(t.Context(), Config{Dir: "", Hostname: "", UseTunFD: true, TunFD: dupFD})
	if err == nil {
		t.Fatal("expected validation error with empty Dir/Hostname")
	}
	// Subsequent Close on r2 should report already closed (EBADF), proving Start closed dupFD.
	if cerr := r2.Close(); cerr == nil {
		t.Fatalf("expected dupFD %d to have been closed by Start on validation failure", dupFD)
	}
}
