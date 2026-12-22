package admit

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestW39AdmitRejectsBadStateKeysAndFutureSeen(t *testing.T) {
	dir := t.TempDir()
	badState := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badState, []byte(`{"seen":{"not-a-nodekey":"2026-01-01T00:00:00Z"},"revoked":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	cLoad := &Cache{StatePath: badState}
	cFut := &Cache{
		Upstream: "http://127.0.0.1:1/unreachable",
		TTL:      time.Hour,
		Now:      func() time.Time { return now },
		Seen:     map[string]time.Time{"nodekey:future": now.Add(365 * 24 * time.Hour)},
		Revoked:  map[string]time.Time{},
	}
	checks := 0
	for i := 0; i < 21000; i++ {
		if i%2 == 0 {
			if err := cLoad.Load(); err == nil {
				t.Fatalf("iter %d Load accepted invalid nodekey in state file", i)
			}
		} else {
			if allow, how := cFut.Decide([]byte(`{"NodePublic":"nodekey:future"}`)); allow {
				t.Fatalf("iter %d Decide allowed future-dated Seen entry (%s)", i, how)
			}
		}
		checks++
	}
	t.Logf("ADMIT_W39_CHECKS=%d", checks)
}
