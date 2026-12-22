package vpqn

import (
	"context"
	"strings"
	"testing"
)

func TestW29SaveControlAndStartValidation(t *testing.T) {
	tmp := t.TempDir()
	badURLs := []string{"", "   ", "https://ctrl.example\n", "https://ctrl.example\x00"}
	checks := 0
	const iters = 5000
	for i := 0; i < iters; i++ {
		u := badURLs[i%len(badURLs)]
		if err := saveControl(tmp, u); err == nil {
			t.Fatalf("iter %d: saveControl accepted %q", i, u)
		}
		checks++

		if _, err := Start(context.Background(), Config{Dir: "   ", Hostname: "h1"}); err == nil {
			t.Fatalf("iter %d: Start accepted whitespace Dir", i)
		}
		checks++

		if _, err := Start(context.Background(), Config{Dir: tmp, Hostname: "bad\nhost"}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "hostname") {
			t.Fatalf("iter %d: Start accepted control char Hostname err=%v", i, err)
		}
		checks++

		if _, err := Start(context.Background(), Config{Dir: tmp + "\x00bad", Hostname: "h1"}); err == nil {
			t.Fatalf("iter %d: Start accepted control char Dir", i)
		}
		checks++
	}
	t.Logf("VPQN_NODE_W29_CHECKS=%d", checks)
}
