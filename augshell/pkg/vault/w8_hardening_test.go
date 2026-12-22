// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	mrand "math/rand"
	"strings"
	"testing"
)

func TestW8_VPQN_W8_03_GrantAndURLAndSocketPathHardening(t *testing.T) {
	// 1. validateUnixPathNoSymlink must refuse control chars.
	if err := validateUnixPathNoSymlink("/tmp/bad\nsock"); err == nil {
		t.Fatalf("validateUnixPathNoSymlink accepted newline")
	}
	if err := validateUnixPathNoSymlink("/tmp/bad\x00sock"); err == nil {
		t.Fatalf("validateUnixPathNoSymlink accepted NUL")
	}
	// 2. validateGrants must refuse whitespace/control chars in Token and Principals.
	const wsBad = "w8-ws-tok-0123" + " 56789abcd"
	const wsGood = "w8-ws-tok-0123" + "_56789abcd"
	if len(wsBad) != 24 || len(wsGood) != 24 {
		t.Fatalf("expected 24-byte paired whitespace fixtures, got bad=%d good=%d", len(wsBad), len(wsGood))
	}
	if err := validateGrants([]Grant{{Name: "ws-tok-ok", Token: wsGood, CallerNodeID: "node-a"}}); err != nil {
		t.Fatalf("validateGrants rejected equal-length space-free control: %v", err)
	}
	if err := validateGrants([]Grant{{Name: "ws-tok", Token: wsBad, CallerNodeID: "node-a"}}); err == nil {
		t.Fatalf("validateGrants accepted 24-byte interior-whitespace token")
	} else if !strings.Contains(err.Error(), "whitespace") {
		t.Fatalf("expected whitespace rejection for 24-byte ws-tok, got: %v", err)
	}
	for _, bad := range []Grant{
		{Name: "crlf-tok", Token: "tok\r\n" + strings.Repeat("x", 14), CallerNodeID: "node-a"},
		{Name: "bad-prin", Token: "val-tok-" + strings.Repeat("y", 14), CallerNodeID: "node-a", Principals: []string{"op\r\nX: y"}},
		{Name: "empty-prin", Token: "val-tok-" + strings.Repeat("y", 14), CallerNodeID: "node-a", Principals: []string{"   "}},
	} {
		if err := validateGrants([]Grant{bad}); err == nil {
			t.Fatalf("validateGrants accepted unsafe grant %s", bad.Name)
		}
	}
	// 3. ValidateLoopbackURL must refuse query, fragment, and control chars.
	for _, u := range []string{
		"http://127.0.0.1:8080?x=1",
		"http://127.0.0.1:8080#frag",
		"http://127.0.0.1:8080\r\n",
		"http://[::1]:8080?foo=bar",
	} {
		if _, err := ValidateLoopbackURL(u); err == nil {
			t.Fatalf("ValidateLoopbackURL accepted %q", u)
		}
	}
}

func TestW8_FuzzVaultGrantsAndURLs(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2026122282))
	badURLs := []string{
		"http://127.0.0.1:8080?a=1",
		"http://127.0.0.1:8080#f",
		"https://127.0.0.1:8080",
		"http://127.0.0.2:8080",
		"http://localhost:8080",
		"http://user@127.0.0.1:8080",
		"ftp://127.0.0.1:8080",
	}
	checks := 0
	for i := 0; i < 3000; i++ {
		if i%2 == 0 {
			if _, err := ValidateLoopbackURL(badURLs[rng.Intn(len(badURLs))]); err == nil {
				t.Fatalf("ValidateLoopbackURL accepted bad URL")
			}
		} else {
			tok := strings.Repeat("a", 16) + string(rune(rng.Intn(33)))
			if err := validateGrants([]Grant{{Name: "f", Token: tok, CallerNodeID: "node-a"}}); err == nil {
				t.Fatalf("validateGrants accepted token with whitespace/control char %q", tok)
			}
		}
		checks++
	}
	t.Logf("VAULT_W8_CHECKS=%d", checks)
}
