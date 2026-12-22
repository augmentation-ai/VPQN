// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// VPQN-W1-05: Audit Open must refuse hardlinks (nlink != 1) and VerifyChain must reject duplicate JSON keys.
func TestW1_VPQN_W1_05_HardlinkAndDuplicateJSONKeys(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	l, err := Open(logPath, func() time.Time { return time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(Entry{CallerNodeID: "a", TargetNodeID: "b", Principal: "op", Scope: "exec.readonly", Action: "id", Decision: "ALLOW"}); err != nil {
		t.Fatal(err)
	}
	// Hardlink test.
	linkPath := filepath.Join(dir, "audit-hardlink.jsonl")
	if err := os.Link(logPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(linkPath, nil); !errors.Is(err, ErrHardlinkRefused) {
		t.Errorf("VPQN-W1-05 Open accepted hardlinked audit log: got %v want ErrHardlinkRefused", err)
	}
	_ = os.Remove(linkPath)

	// Duplicate JSON key injection test (e.g. second "decision":"DENY" shadows "ALLOW" while hash matches unmarshaled struct).
	dupPath := filepath.Join(dir, "dup.jsonl")
	e := Entry{Seq: 1, TimestampUTC: "2026-12-22T00:00:00Z", CallerNodeID: "a", TargetNodeID: "b", Principal: "op", Scope: "s", Action: "a", Decision: "DENY", PrevHash: GenesisHash}
	rawP, _ := json.Marshal(entryPayload{Seq: e.Seq, TimestampUTC: e.TimestampUTC, CallerNodeID: e.CallerNodeID, TargetNodeID: e.TargetNodeID, Principal: e.Principal, Scope: e.Scope, Action: e.Action, Decision: e.Decision, PrevHash: e.PrevHash})
	sum := sha256.Sum256(rawP)
	h := hex.EncodeToString(sum[:])
	dupLine := fmt.Sprintf(`{"seq":1,"timestamp_utc":"2026-12-22T00:00:00Z","caller_node_id":"a","target_node_id":"b","principal":"op","scope":"s","action":"a","decision":"ALLOW","decision":"DENY","prev_hash":"%s","hash":"%s"}`+"\n", GenesisHash, h)
	if err := os.WriteFile(dupPath, []byte(dupLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyChain(dupPath); err == nil {
		t.Errorf("VPQN-W1-05 VerifyChain accepted duplicate JSON key in audit record")
	}
}

func TestW1_FuzzAuditChainProperty(t *testing.T) {
	dir := t.TempDir()
	rng := mrand.New(mrand.NewSource(0x5650514e05))
	checks := 0
	for i := 0; i < 250; i++ {
		p := filepath.Join(dir, fmt.Sprintf("f-%d.jsonl", i))
		n := rng.Intn(80)
		b := make([]byte, n)
		for j := range b {
			b[j] = byte(rng.Intn(256))
		}
		_ = os.WriteFile(p, b, 0o600)
		// Must never panic on arbitrary garbage.
		_, _, _ = VerifyChain(p)
		checks++
	}
	t.Logf("AUDIT_W1_CHECKS=%d", checks)
}
