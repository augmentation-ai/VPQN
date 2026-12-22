package vpqn

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestW36VPQNPreDirConfigPinAndFetchURL(t *testing.T) {
	base := t.TempDir()
	n := &Node{}
	badPins := []string{"short", strings.Repeat("A", 64), strings.Repeat("g", 64)}
	badURLs := []string{"http://", "http:///path", "http://user:pass@peer/ok"}
	checks := 0
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for i := 0; i < 18000; i++ {
		switch i % 3 {
		case 0:
			var cfg Config
			dir := filepath.Join(base, "never-created")
			switch (i / 3) % 4 {
			case 0:
				cfg = Config{Dir: dir, Hostname: "h", ControlURL: "https://coord", PQPort: -1}
			case 1:
				cfg = Config{Dir: dir, Hostname: "h", ControlURL: "https://coord", APIAddr: "0.0.0.0:9999"}
			case 2:
				cfg = Config{Dir: dir, Hostname: "h", ControlURL: "https://coord", Interval: -time.Second}
			case 3:
				cfg = Config{Dir: dir, Hostname: "h", ControlURL: "https://coord", JoinTimeout: -time.Second}
			}
			if _, err := Start(ctx, cfg); err == nil {
				t.Fatalf("iter %d Start accepted invalid config %+v", i, cfg)
			}
			if _, statErr := os.Stat(dir); statErr == nil {
				t.Fatalf("iter %d Start created Dir before validating config %+v", i, cfg)
			}
		case 1:
			pin := badPins[(i/3)%len(badPins)]
			if _, err := n.DialPQ(ctx, netip.AddrFrom4([4]byte{100, 64, 0, 1}).String()+":8443", pin); err == nil || !strings.Contains(err.Error(), "pin") {
				t.Fatalf("iter %d DialPQ pin=%q err=%v want pin error before dial", i, pin, err)
			}
		case 2:
			u := badURLs[(i/3)%len(badURLs)]
			if _, err := validateFetchURL([]byte(u)); err == nil {
				t.Fatalf("iter %d validateFetchURL accepted %q", i, u)
			}
		}
		checks++
	}
	if _, err := validateFetchURL([]byte("http://peer/ok")); err != nil {
		t.Fatalf("happy path validateFetchURL failed: %v", err)
	}
	t.Logf("VPQN_W36_CHECKS=%d", checks)
}
