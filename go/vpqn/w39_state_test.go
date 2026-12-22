package vpqn

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestW39VPQNStateStrictJSONNoDupKeys(t *testing.T) {
	dir := t.TempDir()
	tsDir := filepath.Join(dir, "tsnet")
	if err := os.MkdirAll(tsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	p1 := base64.StdEncoding.EncodeToString([]byte(`{"ControlURL":"https://good.example"}`))
	p2 := base64.StdEncoding.EncodeToString([]byte(`{"ControlURL":"https://evil.example"}`))
	dupState := `{"profile-1":"` + p1 + `","profile-1":"` + p2 + `"}`
	if err := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte(dupState), 0o600); err != nil {
		t.Fatal(err)
	}

	checks := 0
	for i := 0; i < 21000; i++ {
		if i%2 == 0 {
			if _, err := savedControlFromState(dir); err == nil {
				t.Fatalf("iter %d savedControlFromState accepted duplicate JSON key", i)
			}
		} else {
			if neverJoined(dir) {
				t.Fatalf("iter %d neverJoined returned true on duplicate JSON key state", i)
			}
		}
		checks++
	}
	t.Logf("VPQN_STATE_W39_CHECKS=%d", checks)
}
