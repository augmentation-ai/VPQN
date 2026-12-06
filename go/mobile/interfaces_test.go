package mobile

import (
	"net"
	"testing"
)

func TestParseInterfaces(t *testing.T) {
	got, err := parseInterfaces("lo 1 65536 ul | 127.0.0.1/8 ::1/128\nwlan0 30 1500 ubm | 192.0.2.20/24 fe80::1/64\nrmnet0 12 1400 up |\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d interfaces", len(got))
	}
	w := got[1]
	if w.Name != "wlan0" || w.Index != 30 || w.MTU != 1500 || w.Flags&net.FlagUp == 0 || w.Flags&net.FlagLoopback != 0 {
		t.Errorf("wlan0: %+v", w.Interface)
	}
	if len(w.AltAddrs) != 2 || w.AltAddrs[0].String() != "192.0.2.20/24" {
		t.Errorf("wlan0 addrs: %v", w.AltAddrs)
	}
	if !got[0].IsLoopback() || got[2].Flags&net.FlagPointToPoint == 0 || got[2].AltAddrs == nil {
		t.Errorf("lo/rmnet0: %+v %+v", got[0].Interface, got[2])
	}
	for _, bad := range []string{"wlan0 x 1500 u |", "wlan0 1 1500 z |", "wlan0 1 1500 u | 192.0.2.300/24", "wlan0 1500 u"} {
		if _, err := parseInterfaces(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
