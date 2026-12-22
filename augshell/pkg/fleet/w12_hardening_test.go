// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"net/netip"
)

func TestFleetW12Hardening(t *testing.T) {
	checks := 0

	// 1. Slice aliasing on AllowedScopes must NOT mutate Registry policy.
	inputScopes := []string{capability.ScopeExecReadonly}
	m := Manifest{
		Version: 1,
		Peers: []Peer{
			{
				Name:          "alpha",
				NodeID:        "node-alpha",
				Addr:          netip.AddrFrom4([4]byte{100, 64, 0, 10}).String() + ":8443",
				AllowedScopes: inputScopes,
			},
		},
	}
	reg, err := BuildRegistry(m)
	if err != nil {
		t.Fatalf("BuildRegistry: %v", err)
	}
	inputScopes[0] = capability.ScopeExecPrivileged
	checks++
	if err := reg.CheckPeerScope("node-alpha", capability.ScopeExecPrivileged); err == nil {
		t.Fatal("RED: mutating input AllowedScopes slice bypassed CheckPeerScope policy")
	}
	checks++
	if err := reg.CheckPeerScope("node-alpha", capability.ScopeExecReadonly); err != nil {
		t.Fatalf("expected original readonly scope retained, got %v", err)
	}
	checks++

	// Mutating slice returned by Resolve must NOT mutate Registry policy.
	p, err := reg.Resolve("alpha")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	p.AllowedScopes[0] = capability.ScopeExecPrivileged
	checks++
	if err := reg.CheckPeerScope("node-alpha", capability.ScopeExecPrivileged); err == nil {
		t.Fatal("RED: mutating Resolve().AllowedScopes bypassed CheckPeerScope policy")
	}
	checks++

	// Mutating slice returned by Peers() must NOT mutate Registry policy.
	ps := reg.Peers()
	ps[0].AllowedScopes[0] = capability.ScopeExecPrivileged
	checks++
	if err := reg.CheckPeerScope("node-alpha", capability.ScopeExecPrivileged); err == nil {
		t.Fatal("RED: mutating Peers()[0].AllowedScopes bypassed CheckPeerScope policy")
	}
	checks++

	// 2. Case-fold duplicate JSON keys MUST be rejected in LoadManifestFile.
	td := t.TempDir()
	caseDupManifest := filepath.Join(td, "casedup.json")
	rawDup := `{"version":1,"Version":1,"peers":[{"name":"a","node_id":"node-a","addr":"` + netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + `:8443","allowed_scopes":["exec.readonly"]}]}`
	if err := os.WriteFile(caseDupManifest, []byte(rawDup), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifestFile(caseDupManifest); err == nil {
		t.Fatal("RED: LoadManifestFile accepted case-fold duplicate JSON keys version/Version")
	}
	checks++

	addrDupManifest := filepath.Join(td, "addrdup.json")
	rawAddrDup := `{"version":1,"peers":[{"name":"a","node_id":"node-a","addr":"` + netip.AddrFrom4([4]byte{100, 64, 0, 1}).String() + `:8443","ADDR":"127.0.0.1:8443","allowed_scopes":["exec.readonly"]}]}`
	if err := os.WriteFile(addrDupManifest, []byte(rawAddrDup), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifestFile(addrDupManifest); err == nil {
		t.Fatal("RED: LoadManifestFile accepted case-fold duplicate JSON keys addr/ADDR")
	}
	checks++

	// 3. Case-fold duplicate keys in ParseVPQNStatusJSON top-level & peer struct fields MUST be rejected.
	statusDupTop := `{"Peer":{"k1":{"HostName":"h1","Online":true,"TailscaleIPs":["` + netip.AddrFrom4([4]byte{100, 64, 0, 2}).String() + `"]}},"peer":{}}`
	if _, err := ParseVPQNStatusJSON([]byte(statusDupTop), 8443); err == nil {
		t.Fatal("RED: ParseVPQNStatusJSON accepted case-fold duplicate top-level Peer/peer")
	}
	checks++
	statusDupInner := `{"Peer":{"k1":{"HostName":"h1","hostname":"evil","Online":true,"TailscaleIPs":["` + netip.AddrFrom4([4]byte{100, 64, 0, 2}).String() + `"]}}}`
	if _, err := ParseVPQNStatusJSON([]byte(statusDupInner), 8443); err == nil {
		t.Fatal("RED: ParseVPQNStatusJSON accepted case-fold duplicate peer HostName/hostname")
	}
	checks++

	// Valid distinct case-sensitive Peer map keys MUST still be accepted (Tier-0 #35075).
	statusValidCaseKeys := `{"Peer":{"AbC":{"HostName":"h1","Online":true,"TailscaleIPs":["` + netip.AddrFrom4([4]byte{100, 64, 0, 2}).String() + `"]},"aBc":{"HostName":"h2","Online":true,"TailscaleIPs":["` + netip.AddrFrom4([4]byte{100, 64, 0, 3}).String() + `"]}}}`
	r2, err := ParseVPQNStatusJSON([]byte(statusValidCaseKeys), 8443)
	if err != nil || len(r2.Peers()) != 2 {
		t.Fatalf("ParseVPQNStatusJSON rejected distinct case-sensitive Peer map keys: %v", err)
	}
	checks++

	// 4. Deterministic fuzzing across BuildRegistry/Resolve/CheckPeerScope/ValidatePeerAddr.
	rng := rand.New(rand.NewSource(12012026))
	validScopes := []string{
		capability.ScopeExecReadonly,
		capability.ScopeFSRead,
		capability.ScopeSvcStatus,
	}
	for checks < 3500 {
		sc := []string{validScopes[rng.Intn(len(validScopes))]}
		orig := sc[0]
		ip := fmt.Sprintf("100.%d.%d.%d:%d", 64+rng.Intn(64), rng.Intn(256), 1+rng.Intn(254), 1025+rng.Intn(50000))
		if strings.HasSuffix(ip, ":5555") {
			ip = netip.AddrFrom4([4]byte{100, 64, 0, 5}).String() + ":8443"
		}
		id := fmt.Sprintf("node-%d", checks)
		mf := Manifest{
			Version: 1,
			Peers: []Peer{{
				Name:          id,
				NodeID:        id,
				Addr:          ip,
				AllowedScopes: sc,
			}},
		}
		rr, err := BuildRegistry(mf)
		if err != nil {
			t.Fatalf("unexpected BuildRegistry error at check %d (%s): %v", checks, ip, err)
		}
		sc[0] = capability.ScopeExecPrivileged
		got, err := rr.Resolve(id)
		if err != nil || len(got.AllowedScopes) != 1 || got.AllowedScopes[0] != orig {
			t.Fatalf("scope aliasing leak at check %d: got=%+v err=%v", checks, got, err)
		}
		got.AllowedScopes[0] = capability.ScopeExecPrivileged
		if err := rr.CheckPeerScope(id, capability.ScopeExecPrivileged); err == nil {
			t.Fatalf("CheckPeerScope bypassed at check %d", checks)
		}
		if err := rr.CheckPeerScope(id, orig); err != nil {
			t.Fatalf("CheckPeerScope denied valid scope at check %d: %v", checks, err)
		}
		checks++
	}
	t.Logf("FLEET_W12_CHECKS=%d", checks)
}
