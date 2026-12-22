package vpqn

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"syscall"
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

func isValidEventLogPath(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return false
		}
	}
	return true
}

// OpenEventLog opens (and verifies) the log at path, creating it if missing.
func OpenEventLog(path string) (*EventLog, error) {
	if !isValidEventLogPath(path) {
		return nil, fmt.Errorf("eventlog: invalid log path")
	}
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

func validateEventFields(e Event) error {
	if strings.TrimSpace(e.Kind) == "" {
		return fmt.Errorf("eventlog: kind is empty")
	}
	for _, s := range []string{e.Kind, e.Device, e.Key} {
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] == 0x7f {
				return fmt.Errorf("eventlog: field contains control character")
			}
		}
	}
	return nil
}

// Append adds one event and flushes it to disk before returning.
func (l *EventLog) Append(e Event) (Event, error) {
	if l == nil || !isValidEventLogPath(l.path) {
		return e, fmt.Errorf("eventlog: invalid log path")
	}
	if err := validateEventFields(e); err != nil {
		return e, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seq == math.MaxInt64 {
		return e, fmt.Errorf("eventlog: sequence overflow")
	}
	if l.last == "" {
		l.last = genesis
	}
	l.seq++
	e.Seq, e.Prev = l.seq, l.last
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.Hash = hashOf(e)
	b, err := json.Marshal(e)
	if err != nil {
		l.seq--
		return e, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		l.seq--
		return e, err
	}
	fi, ferr := f.Stat()
	if ferr != nil || !fi.Mode().IsRegular() {
		f.Close()
		l.seq--
		if ferr != nil {
			return e, ferr
		}
		return e, fmt.Errorf("eventlog: target is not a regular file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		f.Close()
		l.seq--
		return e, fmt.Errorf("eventlog: hardlinked target refused")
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

func rejectDupJSONKeys(raw []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("expected JSON object")
	}
	if err := scanJSONNoDup(dec, tok, false, 0); err != nil {
		return err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return nil
}

const maxEventJSONDepth = 64

func scanJSONNoDup(dec *json.Decoder, tok json.Token, isDataMap bool, depth int) error {
	if depth > maxEventJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds maximum %d", maxEventJSONDepth)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return fmt.Errorf("non-string JSON key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if !isDataMap {
				lk := strings.ToLower(key)
				if _, dup := seenFold[lk]; dup {
					return fmt.Errorf("duplicate JSON key (case-folded) %q", key)
				}
				seenFold[lk] = struct{}{}
			}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			childDataMap := depth == 0 && strings.EqualFold(key, "data")
			if err := scanJSONNoDup(dec, vt, childDataMap, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanJSONNoDup(dec, vt, false, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

// ReadEvents reads every event in the log, refusing symlinks and duplicate JSON keys.
func ReadEvents(path string) ([]Event, error) {
	if !isValidEventLogPath(path) {
		return nil, fmt.Errorf("eventlog: invalid log path")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("eventlog: target is not a regular file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return nil, fmt.Errorf("eventlog: hardlinked target refused")
	}
	var evs []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		if err := rejectDupJSONKeys(sc.Bytes()); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		var e Event
		dec := json.NewDecoder(strings.NewReader(sc.Text()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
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
		if err := validateEventFields(e); err != nil {
			return fmt.Errorf("event %d: %w", e.Seq, err)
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
