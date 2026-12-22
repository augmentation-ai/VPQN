package vpqn

import (
	"crypto/tls"
	"encoding/json"
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
)

// VPQN-W1-08: ReadEvents/OpenEventLog must refuse symlinks and reject duplicate JSON keys.
func TestW1_VPQN_W1_08_EventLogSymlinkAndDuplicateJSON(t *testing.T) {
	dir := t.TempDir()
	realLog := filepath.Join(dir, "events.jsonl")
	l, err := OpenEventLog(realLog)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(Event{Kind: "device-joined", Device: "node-a", Key: "k1"}); err != nil {
		t.Fatal(err)
	}
	symLog := filepath.Join(dir, "sym.jsonl")
	if err := os.Symlink(realLog, symLog); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEvents(symLog); err == nil {
		t.Errorf("VPQN-W1-08 ReadEvents accepted symlink")
	}
	if _, err := OpenEventLog(symLog); err == nil {
		t.Errorf("VPQN-W1-08 OpenEventLog accepted symlink")
	}

	// Duplicate JSON key injection.
	dupLog := filepath.Join(dir, "dup.jsonl")
	ev := Event{Seq: 1, Time: time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC), Kind: "device-left", Device: "b", Prev: genesis}
	ev.Hash = hashOf(ev)
	raw, _ := json.Marshal(ev)
	dupLine := `{"kind":"device-joined",` + string(raw[1:]) + "\n"
	if err := os.WriteFile(dupLog, []byte(dupLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyLog(dupLog); err == nil {
		t.Errorf("VPQN-W1-08 VerifyLog accepted duplicate JSON key in event log")
	}
}

func TestW1_FuzzVPQNProperty(t *testing.T) {
	rng := mrand.New(mrand.NewSource(0x5650514e08))
	protos := []string{"", ipnstate.ProtocolWireGuardV1, ipnstate.ProtocolWireGuardV1TSPQHybridV1, "unknown", "pq-fake"}
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	checks := 0
	for i := 0; i < 500; i++ {
		p := protos[rng.Intn(len(protos))]
		enc := EncryptionOf(p)
		if p != ipnstate.ProtocolWireGuardV1TSPQHybridV1 && enc == "post-quantum" {
			t.Fatalf("unexpected post-quantum badge for %q", p)
		}
		cs := tls.ConnectionState{CurveID: tls.CurveID(rng.Intn(0xffff))}
		_ = IsPQ(cs)
		_ = Describe(cs)
		if i%25 == 0 {
			st := &ipnstate.Status{BackendState: "Running"}
			devs := []Device{{Name: "me", Kind: "self"}, {Name: "peer", Online: rng.Intn(2) == 0, Encryption: enc, PublicKey: "k"}}
			_ = Doctor(DoctorInput{Status: st, Devices: devs, Now: now})
		}
		checks++
	}
	t.Logf("VPQN_W1_CHECKS=%d", checks)
}
