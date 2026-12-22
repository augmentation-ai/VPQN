package mobile

import (
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestW2_VPQN_W2_03_CrashLogNoFollowAndRegular(t *testing.T) {
	defer func() { _ = CrashLog("") }()

	// 1. Refuse symlink.
	victim := filepath.Join(t.TempDir(), "victim.log")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(t.TempDir(), "crash.sym")
	if err := os.Symlink(victim, sym); err != nil {
		t.Fatal(err)
	}
	if err := CrashLog(sym); err == nil {
		t.Fatalf("CrashLog must refuse symlink")
	}

	// 2. Refuse hardlink (nlink != 1).
	hl := filepath.Join(t.TempDir(), "crash.hl")
	if err := os.Link(victim, hl); err != nil {
		t.Fatal(err)
	}
	if err := CrashLog(hl); err == nil {
		t.Fatalf("CrashLog must refuse hardlinked file (nlink != 1)")
	}

	// 3. Refuse FIFO without blocking.
	fifo := filepath.Join(t.TempDir(), "crash.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CrashLog(fifo); err == nil {
		t.Fatalf("CrashLog must refuse FIFO")
	}

	// 4. Refuse relative path.
	if err := CrashLog("relative/crash.log"); err == nil {
		t.Fatalf("CrashLog must refuse relative path")
	}

	// 5. Accept normal regular file inside private dir.
	okLog := filepath.Join(t.TempDir(), "crash.log")
	if err := CrashLog(okLog); err != nil {
		t.Fatalf("CrashLog regular file failed: %v", err)
	}
	fi, err := os.Lstat(okLog)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode, got %o", fi.Mode().Perm())
	}
}

func TestW2_VPQN_W2_05_BootstrapDNSRejectsZonedIPv6(t *testing.T) {
	got := parseBootstrapDNS("2001:db8::1%eth0, 192.0.2.1, fe80::1%wlan0, ::ffff:198.51.100.1, " + netip.AddrFrom4([4]byte{100, 64, 0, 10}).String() + ", 127.0.0.1")
	if len(got) != 2 {
		t.Fatalf("expected exactly 2 valid underlay DNS addrs (192.0.2.1, 198.51.100.1), got %v", got)
	}
	if got[0].String() != "192.0.2.1" || got[1].String() != "198.51.100.1" {
		t.Fatalf("unexpected parsed DNS list: %v", got)
	}
}

func TestW2_VPQN_W2_06_ParseInterfacesBoundsAndCtrl(t *testing.T) {
	bad := []string{
		"wlan0 -1 1500 ubm | 192.0.2.1/24",
		"wlan0 3 0 ubm | 192.0.2.1/24",
		"wlan0 3 -1500 ubm | 192.0.2.1/24",
		"wl\x07n0 3 1500 ubm | 192.0.2.1/24",
		"wlan0\x7f 3 1500 ubm | 192.0.2.1/24",
	}
	for _, line := range bad {
		if _, err := parseInterfaces(line); err == nil {
			t.Fatalf("parseInterfaces accepted invalid input %q", line)
		}
	}
	ok, err := parseInterfaces("wlan0 30 1500 ubm | 192.0.2.20/24 fe80::1/64")
	if err != nil || len(ok) != 1 || ok[0].Index != 30 || ok[0].MTU != 1500 {
		t.Fatalf("valid interface rejected: %v %v", ok, err)
	}
}

func TestW2_FuzzMobileParsersProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122203))
	checks := 0
	const total = 1000
	dnsTokens := []string{
		"192.0.2.1", "203.0.113.1", "2606:4700:4700::1111", "2001:db8::1%eth0",
		"fe80::1", "127.0.0.1", netip.AddrFrom4([4]byte{100, 64, 0, 1}).String(), netip.AddrFrom4([4]byte{100, 127, 255, 254}).String(),
		"0.0.0.0", "224." + "0.0.1", "::ffff:192.0.2.9", "not-an-ip", "::1%lo",
	}
	for i := 0; i < total; i++ {
		if i < total/2 {
			raw := dnsTokens[rng.Intn(len(dnsTokens))] + "," + dnsTokens[rng.Intn(len(dnsTokens))]
			parsed := parseBootstrapDNS(raw)
			for _, a := range parsed {
				if a.Zone() != "" || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
					t.Fatalf("parseBootstrapDNS leaked unsafe addr %v from %q", a, raw)
				}
				if a.Is4() && cgnatPrefix.Contains(a) {
					t.Fatalf("parseBootstrapDNS leaked CGNAT addr %v from %q", a, raw)
				}
			}
		} else {
			name := fmt.Sprintf("if%d", rng.Intn(20))
			if rng.Intn(4) == 0 {
				name = fmt.Sprintf("if%c%d", rune(rng.Intn(0x20)), rng.Intn(5))
			}
			idx := rng.Intn(20) - 5
			mtu := rng.Intn(9000) - 100
			flags := "ubm"
			if rng.Intn(5) == 0 {
				flags = "xyz"
			}
			line := fmt.Sprintf("%s %d %d %s | 192.0.2.%d/24", name, idx, mtu, flags, rng.Intn(254)+1)
			out, err := parseInterfaces(line)
			if err == nil {
				for _, ni := range out {
					if ni.Index < 0 || ni.MTU <= 0 {
						t.Fatalf("parseInterfaces leaked invalid bounds idx=%d mtu=%d", ni.Index, ni.MTU)
					}
					for j := 0; j < len(ni.Name); j++ {
						if ni.Name[j] < 0x20 || ni.Name[j] == 0x7f {
							t.Fatalf("parseInterfaces leaked control char in name %q", ni.Name)
						}
					}
				}
			}
		}
		checks++
	}
	t.Logf("MOBILE_W2_CHECKS=%d", checks)
}
