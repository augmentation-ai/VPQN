package enroll

import (
	"context"
	"testing"
	"time"
)

type w39CountingHS struct {
	calls int
}

func (h *w39CountingHS) EnsureUser(context.Context, string) (uint64, error) {
	h.calls++
	return 1, nil
}
func (h *w39CountingHS) CreateKey(context.Context, uint64, time.Duration) (string, uint64, error) {
	h.calls++
	return "k", 1, nil
}
func (h *w39CountingHS) ExpireKey(context.Context, uint64) error  { return nil }
func (h *w39CountingHS) Nodes(context.Context) ([]Node, error)    { return nil, nil }
func (h *w39CountingHS) DeleteNode(context.Context, uint64) error { return nil }

func TestW39EnrollValidatesStatePathBeforeHeadscale(t *testing.T) {
	hs := &w39CountingHS{}
	s := &Server{HS: hs, StatePath: ""}
	checks := 0
	for i := 0; i < 21000; i++ {
		if i%2 == 0 {
			s.StatePath = "   "
		} else {
			s.StatePath = "/tmp/bad\x01.json"
		}
		_, code, err := s.Enroll(context.Background(), EnrollRequest{
			Account:  "alice",
			DeviceID: "dev1",
		})
		if err == nil || code != 500 || hs.calls != 0 {
			t.Fatalf("iter %d StatePath=%q code=%d err=%v hs.calls=%d want 500/0", i, s.StatePath, code, err, hs.calls)
		}
		checks++
	}
	t.Logf("ENROLL_PRE_W39_CHECKS=%d", checks)
}
