package mobile

import (
	"strings"
	"testing"
)

func TestW35MobileSetExitNodeCtrlValidation(t *testing.T) {
	checks := 0
	const iters = 9250

	for i := 0; i < iters; i++ {
		if err := SetExitNode("exit\x01node"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("SetExitNode ctrl err=%v want control character", err)
		}
		checks++
		if err := SetExitNode("exit\x7fnode"); err == nil || !strings.Contains(err.Error(), "control character") {
			t.Fatalf("SetExitNode DEL err=%v want control character", err)
		}
		checks++
	}

	t.Logf("MOBILE_W35_CHECKS=%d", checks)
}
