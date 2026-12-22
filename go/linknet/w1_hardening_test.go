package linknet

import (
	"context"
	"testing"
)

// VPQN-W1-10: Invalid URL must return an error (not nil-deref panic), and OnUnlink must reject unsafe deviceIDs.
func TestW1_VPQN_W1_10_InvalidURLNoPanicAndUnsafeDeviceID(t *testing.T) {
	c := &Client{URL: "http://[::1", Secret: "sec"}
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("VPQN-W1-10 Client.do PANICKED on invalid URL: %v", r)
			}
		}()
		var out map[string]any
		if err := c.do(context.Background(), "POST", "/v1/enroll", map[string]string{"a": "b"}, &out); err == nil {
			t.Errorf("VPQN-W1-10 Client.do unexpectedly succeeded on invalid URL")
		}
	}()

	c2 := &Client{URL: "http://127.0.0.1:1", Secret: "sec"}
	for _, bad := range []string{"", "../admin", "a/b", "a?x=1", "a#b", "a\x00b"} {
		if err := c2.OnUnlink(context.Background(), bad); err == nil {
			t.Errorf("VPQN-W1-10 OnUnlink accepted unsafe deviceID %q", bad)
		}
	}
}
