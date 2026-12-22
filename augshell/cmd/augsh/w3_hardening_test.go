// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"math/rand"
	"testing"
)

func TestW3_VPQN_W3_06_StrictJSONForTokenAndBio(t *testing.T) {
	var m map[string]any
	if err := unmarshalStrictJSON([]byte(`{"scope":"a","scope":"b"}`), &m); err == nil {
		t.Fatalf("expected duplicate JSON key rejection")
	}
	if err := unmarshalStrictJSON([]byte(`{"nested":{"x":1,"x":2}}`), &m); err == nil {
		t.Fatalf("expected nested duplicate JSON key rejection")
	}
	if err := unmarshalStrictJSON([]byte(`{"ok":true} garbage`), &m); err == nil {
		t.Fatalf("expected trailing JSON rejection")
	}
	if err := unmarshalStrictJSON([]byte(`{"ok":true,"n":1}`), &m); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
}

func TestW3_FuzzAugshStrictJSONProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122215))
	checks := 0
	const total = 500
	samples := []struct {
		raw  string
		want bool
	}{
		{`{"a":1,"b":2}`, true},
		{`{"a":1,"a":2}`, false},
		{`{"a":{"b":1,"b":2}}`, false},
		{`[{"x":1},{"x":2}]`, true},
		{`[{"x":1,"x":2}]`, false},
		{`{"a":1}{"b":2}`, false},
		{`{"a":1} `, true},
		{`{bad`, false},
	}
	for i := 0; i < total; i++ {
		sc := samples[rng.Intn(len(samples))]
		var dst any
		got := unmarshalStrictJSON([]byte(sc.raw), &dst) == nil
		if got != sc.want {
			t.Fatalf("case %d raw=%q got=%v want=%v", i, sc.raw, got, sc.want)
		}
		checks++
	}
	t.Logf("AUGSH_W3_CHECKS=%d", checks)
}
