// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
)

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// A rejected configuration must not leave the TCP port bound: the same port must be usable at once with a valid one.
func TestRejectedLoopbackStartReleasesThePortAtOnce(t *testing.T) {
	ca, err := cert.NewCA("r6-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	good := Grant{Name: "g", Token: "good-grant-token-0123456789", CallerNodeID: "node-a", Scopes: []string{capability.ScopeExecReadonly}}
	var tooMany []Grant
	for i := 0; i <= MaxGrants; i++ {
		tooMany = append(tooMany, Grant{Name: fmt.Sprintf("g%d", i), Token: fmt.Sprintf("token-%02d-0123456789abcdef", i), CallerNodeID: "node-a"})
	}
	for _, c := range []struct {
		name   string
		grants []Grant
	}{{"65 grants", tooMany}, {"no grants", nil}} {
		addr := freeLoopbackAddr(t)
		if s, err := StartLoopback(addr, ServerConfig{Grants: c.grants, CA: ca}); !errors.Is(err, ErrBadGrant) {
			if s != nil {
				_ = s.Close()
			}
			t.Fatalf("%s: want ErrBadGrant, got %v", c.name, err)
		}
		s, err := StartLoopback(addr, ServerConfig{Grants: []Grant{good}, CA: ca})
		if err != nil {
			t.Fatalf("%s: the rejected start left %s bound: %v", c.name, addr, err)
		}
		_ = s.Close()
	}
	// the same holds for the other rejections that come after the listener opens
	addr := freeLoopbackAddr(t)
	if s, err := StartLoopback(addr, ServerConfig{Grants: []Grant{good}}); err == nil {
		_ = s.Close()
		t.Fatal("a missing CA must be refused")
	}
	s, err := StartLoopback(addr, ServerConfig{Grants: []Grant{good}, CA: ca})
	if err != nil {
		t.Fatalf("a missing-CA start left %s bound: %v", addr, err)
	}
	_ = s.Close()
}

// The stated contract is exactly 127.0.0.1 and ::1 (SPEC, CHANGELOG, help text); the code must not accept more.
func TestLoopbackContractIsExactlyTheStatedAddresses(t *testing.T) {
	ca, err := cert.NewCA("r6-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	good := Grant{Name: "g", Token: "good-grant-token-0123456789", CallerNodeID: "node-a", Scopes: []string{capability.ScopeExecReadonly}}
	for _, h := range []string{"127.0.0.2", "127.255.255.254", "[::ffff:127.0.0.1]", "localhost"} {
		if _, err := ValidateLoopbackURL("http://" + h + ":8080"); !errors.Is(err, ErrNonLoopback) {
			t.Errorf("ValidateLoopbackURL(%s): want ErrNonLoopback, got %v", h, err)
		}
		if s, err := StartLoopback(h+":0", ServerConfig{Grants: []Grant{good}, CA: ca}); !errors.Is(err, ErrNonLoopback) {
			if s != nil {
				_ = s.Close()
			}
			t.Errorf("StartLoopback(%s:0): want ErrNonLoopback, got %v", h, err)
		}
	}
	for _, u := range []string{"http://127.0.0.1:8080", "http://[::1]:8080"} {
		if _, err := ValidateLoopbackURL(u); err != nil {
			t.Errorf("ValidateLoopbackURL(%s): %v", u, err)
		}
	}
}
