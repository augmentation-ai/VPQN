package vpqn

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// EventLog is an append-only, hash-chained JSON-lines log. Each line carries
// the SHA-256 of the previous line, so any edit, deletion or reordering is
// detected by Verify. It is the hook a later protective watcher reads
// (anomaly detection, canary records); Hook, when set, is called on every
// event so the watcher can act live.
type EventLog struct {
	mu   sync.Mutex
	path string
	last string
	seq  int64
	Hook func(Event)
}

type Event struct {
	Seq    int64             `json:"seq"`
	Time   time.Time         `json:"time"`
	Kind   string            `json:"kind"` // device-joined, device-left, key-changed, path-changed, finding, canary
	Device string            `json:"device,omitempty"`
	Key    string            `json:"key,omitempty"`
	Data   map[string]string `json:"data,omitempty"`
	Prev   string            `json:"prev"`
	Hash   string            `json:"hash"`
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// OpenEventLog opens (and verifies) the log at path, creating it if missing.
func OpenEventLog(path string) (*EventLog, error) {
	l := &EventLog{path: path, last: genesis}
	evs, err := ReadEvents(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err := verify(evs); err != nil {
		return nil, err
	}
	if n := len(evs); n > 0 {
		l.last, l.seq = evs[n-1].Hash, evs[n-1].Seq
	}
	return l, nil
}

func hashOf(e Event) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Append adds one event and flushes it to disk before returning.
func (l *EventLog) Append(e Event) (Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.Seq, e.Prev = l.seq, l.last
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.Hash = hashOf(e)
	b, _ := json.Marshal(e)
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		l.seq--
		return e, err
	}
	if _, err = f.Write(append(b, '\n')); err == nil {
		err = f.Sync()
	}
	f.Close()
	if err != nil {
		l.seq--
		return e, err
	}
	l.last = e.Hash
	if l.Hook != nil {
		l.Hook(e)
	}
	return e, nil
}

// ReadEvents reads every event in the log.
func ReadEvents(path string) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var evs []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		evs = append(evs, e)
	}
	return evs, sc.Err()
}

// VerifyLog checks the whole chain and returns the number of events.
func VerifyLog(path string) (int, error) {
	evs, err := ReadEvents(path)
	if err != nil {
		return 0, err
	}
	return len(evs), verify(evs)
}

func verify(evs []Event) error {
	prev := genesis
	for i, e := range evs {
		if e.Seq != int64(i+1) {
			return fmt.Errorf("event %d: sequence %d, want %d (deleted or reordered)", i+1, e.Seq, i+1)
		}
		if e.Prev != prev {
			return fmt.Errorf("event %d: chain broken (previous hash does not match)", e.Seq)
		}
		if hashOf(e) != e.Hash {
			return fmt.Errorf("event %d: content changed after it was written", e.Seq)
		}
		prev = e.Hash
	}
	return nil
}

// Diff compares two device lists and returns the events between them.
func Diff(before, after []Device) []Event {
	old := map[string]Device{}
	for _, d := range before {
		old[d.Name] = d
	}
	var evs []Event
	seen := map[string]bool{}
	for _, d := range after {
		seen[d.Name] = true
		o, ok := old[d.Name]
		switch {
		case !ok:
			evs = append(evs, Event{Kind: "device-joined", Device: d.Name, Key: d.PublicKey, Data: map[string]string{"kind": d.Kind}})
		case o.PublicKey != d.PublicKey:
			evs = append(evs, Event{Kind: "key-changed", Device: d.Name, Key: d.PublicKey, Data: map[string]string{"old_key": o.PublicKey}})
		case o.Path != d.Path:
			evs = append(evs, Event{Kind: "path-changed", Device: d.Name, Key: d.PublicKey, Data: map[string]string{"from": o.Path, "to": d.Path}})
		}
	}
	for _, d := range before {
		if !seen[d.Name] {
			evs = append(evs, Event{Kind: "device-left", Device: d.Name, Key: d.PublicKey})
		}
	}
	return evs
}

// KnownKeys returns the public keys the log has seen, for Doctor's new-device rule.
func KnownKeys(path string) map[string]bool {
	evs, err := ReadEvents(path)
	if err != nil {
		return nil
	}
	m := map[string]bool{}
	for _, e := range evs {
		if e.Key != "" {
			m[e.Key] = true
		}
	}
	return m
}
