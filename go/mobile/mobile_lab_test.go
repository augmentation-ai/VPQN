package mobile

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestMobileAgainstLab drives the exact functions the Android app calls
// (Start, DevicesJSON, DoctorJSON, APIAddr, Stop) against a running lab.
// It runs only when VPQN_LAB_CONTROL and VPQN_LAB_KEYFILE are set (lab/e2e.sh sets them).
func TestMobileAgainstLab(t *testing.T) {
	control, keyFile := os.Getenv("VPQN_LAB_CONTROL"), os.Getenv("VPQN_LAB_KEYFILE")
	if control == "" || keyFile == "" {
		t.Skip("no lab: set VPQN_LAB_CONTROL and VPQN_LAB_KEYFILE")
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := Start(t.TempDir(), control, strings.TrimSpace(string(key)), "phone-lab-test", ""); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	if err := Start(t.TempDir(), control, "", "x", ""); err == nil {
		t.Error("second Start must fail while running")
	}
	if !strings.HasPrefix(APIAddr(), "127.0.0.1:") {
		t.Errorf("API not on loopback: %q", APIAddr())
	}
	js, err := DevicesJSON(true)
	if err != nil {
		t.Fatal(err)
	}
	var devs []map[string]any
	if err := json.Unmarshal([]byte(js), &devs); err != nil {
		t.Fatal(err)
	}
	reach := map[string]bool{}
	for _, d := range devs {
		reach[d["name"].(string)] = d["reachable"].(bool)
		t.Logf("device %-16v kind=%-8v path=%-6v reachable=%v", d["name"], d["kind"], d["path"], d["reachable"])
	}
	if !reach["living-room-tv"] {
		t.Error("phone (tag:app) cannot reach the TV")
	}
	if _, seen := reach["kid-phone"]; seen {
		t.Error("phone sees the kid's phone; the sharing rules should hide it")
	}
	f, err := DoctorJSON()
	if err != nil || !strings.HasPrefix(f, "[") {
		t.Fatalf("doctor: %v %q", err, f)
	}
	t.Logf("doctor: %s", f)
	h, err := HealthJSON()
	if err != nil || !strings.Contains(h, `"healthy":true`) {
		t.Errorf("health: %v %s", err, h)
	}
	if err := Heal("connectivity-change"); err != nil {
		t.Errorf("heal: %v", err)
	}
	ex, err := ExitNodesJSON()
	if err != nil || !strings.Contains(ex, `"name":"home-exit"`) || strings.Contains(ex, `"in_use":true`) {
		t.Errorf("exit nodes (offered, none in use by default): %v %s", err, ex)
	}
	if err := SetExitNode("living-room-tv"); err == nil {
		t.Error("a device that is not an exit node was accepted")
	}
}
