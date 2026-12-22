package vpqn

import (
	"math"
	"path/filepath"
	"strings"
	"testing"
)

func TestW33EventLogAppendCtrlPathAndSeqOverflow(t *testing.T) {
	checks := 0
	const iters = 8000

	dir := t.TempDir()
	lCtrl := &EventLog{path: filepath.Join(dir, "ev\x01.jsonl"), last: genesis}
	lMax := &EventLog{path: filepath.Join(dir, "max.jsonl"), last: genesis, seq: math.MaxInt64}

	for i := 0; i < iters; i++ {
		if _, err := lCtrl.Append(Event{Kind: "test"}); err == nil || !strings.Contains(err.Error(), "invalid log path") {
			t.Fatalf("Append ctrl path err=%v want invalid log path", err)
		}
		checks++

		if _, err := lMax.Append(Event{Kind: "test"}); err == nil || !strings.Contains(err.Error(), "overflow") {
			t.Fatalf("Append seq MaxInt64 err=%v want overflow", err)
		}
		checks++
	}

	t.Logf("VPQN_EVENTLOG_W33_CHECKS=%d", checks)
}
