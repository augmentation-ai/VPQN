package vpqn

import "testing"

func TestW33SameControlRejectsBlankAndSlashOnly(t *testing.T) {
	checks := 0
	const iters = 4000

	for i := 0; i < iters; i++ {
		if sameControl("", "") {
			t.Fatalf("sameControl accepted two empty strings")
		}
		checks++
		if sameControl("   ", "///") {
			t.Fatalf("sameControl accepted whitespace vs slash-only")
		}
		checks++
		if sameControl("///", "////") {
			t.Fatalf("sameControl accepted slash-only strings")
		}
		checks++
		if !sameControl("https://coord.example/", "https://coord.example") {
			t.Fatalf("sameControl rejected equivalent coordinator URLs")
		}
		checks++
	}

	t.Logf("VPQN_CTRL_W33_CHECKS=%d", checks)
}
