package enroll

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestW40EnrollControlURLAndSubsecondTTL(t *testing.T) {
	// Valid URLs including existing test form "http://ctl".
	for _, u := range []string{"http://ctl", "https://coord.example", "https://coord.example:8443/path"} {
		if !isSafeControlURL(u) {
			t.Fatalf("expected valid control URL %q", u)
		}
	}

	// Sub-second positive KeyTTL must fail closed instead of emitting ExpiresIn=0.
	sSub := &Server{
		HS:         &w6FakeHS{},
		ControlURL: "https://coord.example",
		Secret:     strings.Repeat("s", 32),
		StatePath:  filepath.Join(t.TempDir(), "state.json"),
		KeyTTL:     500 * time.Millisecond,
	}
	if _, code, err := sSub.Enroll(context.Background(), EnrollRequest{
		Account:    "acct1",
		DeviceID:   "dev1",
		DeviceName: "phone",
	}); err == nil || code != 500 {
		t.Fatalf("expected 500 refusal for sub-second KeyTTL, got code=%d err=%v", code, err)
	}

	badURLs := []string{
		"",
		" ",
		" https://coord.example",
		"https://coord.example ",
		"ftp://coord.example",
		"javascript://coord.example",
		"coord.example",
		"https:///nohost",
		"https://user:pass@example.com",
		"https://coord.example?a=1",
		"https://coord.example#frag",
		"https://coord.example\n",
		"https://coord.example\x00",
		"https://coord.example\x7f",
	}
	checks := 0
	for i := 0; i < 22000; i++ {
		if i%2 == 0 {
			u := badURLs[i%len(badURLs)]
			if isSafeControlURL(u) {
				t.Fatalf("iter %d: expected isSafeControlURL refusal for %q", i, u)
			}
		} else {
			if !isSafeControlURL("https://coord.example") {
				t.Fatalf("iter %d: valid URL rejected", i)
			}
		}
		checks++
	}
	t.Logf("ENROLL_W40_CHECKS=%d", checks)
}
