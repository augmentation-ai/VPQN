package vpqn

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestW27EnrollAndAtomicFileGuards(t *testing.T) {
	tmp := t.TempDir()
	var nilCtx context.Context
	var calls int
	nilLogCfg := Config{
		Enroll: func(ctx context.Context) (string, string, error) {
			calls++
			if calls == 1 {
				return "", "", errors.New("transient")
			}
			return "https://ctrl.example.test", "k1", nil
		},
	}

	checks := 0
	const iters = 5000
	for i := 0; i < iters; i++ {
		if w27MustPanic(t, func() { _, _, _ = enrollWithRetry(nilCtx, Config{}) }) {
			t.Fatalf("iter %d: enrollWithRetry(nil, Config{}) panicked", i)
		}
		if _, _, err := enrollWithRetry(nilCtx, Config{}); err == nil {
			t.Fatalf("iter %d: enrollWithRetry with nil Enroll succeeded", i)
		}
		checks++

		if i == 0 {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if w27MustPanic(t, func() { _, _, _ = enrollWithRetry(ctx, nilLogCfg) }) {
				t.Fatalf("iter %d: enrollWithRetry with nil Logf panicked", i)
			}
		}
		checks++

		if err := writeFileAtomicNoFollow(tmp, "../escape", []byte("x")); err == nil {
			t.Fatalf("iter %d: writeFileAtomicNoFollow allowed ../escape", i)
		}
		if err := writeFileAtomicNoFollow(tmp, "bad\x00name", []byte("x")); err == nil {
			t.Fatalf("iter %d: writeFileAtomicNoFollow allowed NUL name", i)
		}
		checks++

		if _, err := readFileNoFollow(filepath.Join(tmp, "bad\x00path"), 1024); err == nil {
			t.Fatalf("iter %d: readFileNoFollow allowed NUL path", i)
		}
		if _, err := readFileNoFollow(filepath.Join(tmp, "any"), 0); err == nil {
			t.Fatalf("iter %d: readFileNoFollow allowed maxBytes=0", i)
		}
		checks++
	}
	t.Logf("VPQN_NODE_W27_CHECKS=%d", checks)
}
