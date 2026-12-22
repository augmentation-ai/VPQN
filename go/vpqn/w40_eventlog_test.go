package vpqn

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestW40EventLogFieldValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	l, err := OpenEventLog(path)
	if err != nil {
		t.Fatal(err)
	}

	// Refuse empty Kind and control chars in Kind/Device/Key on Append.
	badEvents := []Event{
		{Kind: ""},
		{Kind: "   "},
		{Kind: "device-joined\n"},
		{Kind: "device-joined\x00"},
		{Kind: "device-joined", Device: "phone\r"},
		{Kind: "device-joined", Device: "phone\x7f"},
		{Kind: "device-joined", Key: "k1\t"},
		{Kind: "device-joined", Key: "k1\x01"},
	}
	for i, ev := range badEvents {
		if _, err := l.Append(ev); err == nil {
			t.Fatalf("badEvents[%d]: expected Append refusal for %+v", i, ev)
		}
	}

	// VerifyLog must also reject forged chained events with empty Kind or control chars.
	for i, ev := range badEvents {
		fp := filepath.Join(dir, "bad-"+string(rune('0'+i))+".jsonl")
		e := ev
		e.Seq = 1
		e.Prev = genesis
		e.Time = time.Now().UTC()
		e.Hash = hashOf(e)
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fp, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyLog(fp); err == nil {
			t.Fatalf("badEvents[%d]: expected VerifyLog refusal for %+v", i, ev)
		}
	}

	checks := 0
	for i := 0; i < 22000; i++ {
		if i%2 == 0 {
			ev := badEvents[i%len(badEvents)]
			ev.Seq = 1
			ev.Prev = genesis
			ev.Hash = hashOf(ev)
			if err := verify([]Event{ev}); err == nil {
				t.Fatalf("iter %d: expected verify refusal for %+v", i, ev)
			}
		} else {
			ev := Event{Seq: 1, Kind: "canary", Device: "dev-1", Key: "nodekey:ok", Prev: genesis}
			ev.Hash = hashOf(ev)
			if err := verify([]Event{ev}); err != nil {
				t.Fatalf("iter %d: valid event rejected: %v", i, err)
			}
		}
		checks++
	}
	t.Logf("EVENTLOG_W40_CHECKS=%d", checks)
}
