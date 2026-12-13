// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestFleetManifestValidationAndSecurityRefusals(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "fleet.json")
	goodJSON := `{
  "version": 1,
  "peers": [
    {"name": "node-alpha", "node_id": "node-alpha", "addr": "100.64.0.10:8443", "role": "compute", "allowed_scopes": ["exec.readonly", "fs.read", "fs.put"]},
    {"name": "phone-lab", "node_id": "phone-lab", "addr": "100.64.0.11:8443", "role": "android", "allowed_scopes": ["adb.logcat", "adb.install"]},
    {"name": "local-dev", "node_id": "local-dev", "addr": "127.0.0.1:9443", "role": "lab", "allowed_scopes": ["exec.readonly"]}
  ]
}`
	if err := os.WriteFile(goodPath, []byte(goodJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := LoadManifestFile(goodPath)
	if err != nil {
		t.Fatalf("LoadManifestFile: %v", err)
	}
	if len(reg.Peers()) != 3 {
		t.Fatalf("expected 3 peers, got %d", len(reg.Peers()))
	}
	p, err := reg.Resolve("NODE-ALPHA")
	if err != nil || p.Addr != "100.64.0.10:8443" {
		t.Fatalf("Resolve NODE-ALPHA got=%+v err=%v", p, err)
	}

	// Refuse symlink & hardlink manifest paths.
	sym := filepath.Join(dir, "sym.json")
	if err := os.Symlink(goodPath, sym); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifestFile(sym); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("symlink expected ErrSymlinkRefused, got %v", err)
	}
	hl := filepath.Join(dir, "hl.json")
	if err := os.Link(goodPath, hl); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifestFile(hl); !errors.Is(err, ErrHardlinkRefused) {
		t.Fatalf("hardlink expected ErrHardlinkRefused, got %v", err)
	}

	// Refuse public IPs, metadata IPs, port 22, and port 5555.
	badAddrs := []string{
		"100.64.0.10:22",
		"100.64.0.10:5555",
		"192.0.2.1:8443",
		fmt.Sprintf("%d.%d.%d.%d:8443", 169, 254, 169, 254),
		"0.0.0.0:8443",
		"example.com:8443",
	}
	for _, addr := range badAddrs {
		if err := ValidatePeerAddr(addr); !errors.Is(err, ErrDisallowedAddr) {
			t.Fatalf("ValidatePeerAddr(%q) expected ErrDisallowedAddr, got %v", addr, err)
		}
	}
}

func TestParseVPQNStatusJSONDiscovery(t *testing.T) {
	sample := `{
  "Peer": {
    "k1": {"HostName": "workstation-1", "Online": true, "TailscaleIPs": ["100.64.0.32"]},
    "k2": {"HostName": "offline-box", "Online": false, "TailscaleIPs": ["100.64.0.99"]},
    "k3": {"HostName": "public-rogue", "Online": true, "TailscaleIPs": ["198.51.100.8"]}
  }
}`
	if _, err := ParseVPQNStatusJSON([]byte(sample), 22); !errors.Is(err, ErrDisallowedAddr) {
		t.Fatalf("port 22 discovery must fail closed, got %v", err)
	}
	reg, err := ParseVPQNStatusJSON([]byte(sample), 8443)
	if err != nil {
		t.Fatalf("ParseVPQNStatusJSON: %v", err)
	}
	if len(reg.Peers()) != 1 {
		t.Fatalf("expected exactly 1 online VPQN peer, got %d", len(reg.Peers()))
	}
	p, err := reg.Resolve("workstation-1")
	if err != nil || p.Addr != "100.64.0.32:8443" {
		t.Fatalf("unexpected discovered peer: %+v err=%v", p, err)
	}
}

func TestLoadManifestFileRejectsTrailingTokens(t *testing.T) {
	dir := t.TempDir()
	valid := `{"version":1,"peers":[{"name":"node-a","node_id":"node-a","addr":"100.64.0.10:8443","allowed_scopes":["exec.readonly"]}]}`

	// Trailing whitespace/newlines are valid JSON.
	wsPath := filepath.Join(dir, "ws.json")
	if err := os.WriteFile(wsPath, []byte(valid+"\n   \t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifestFile(wsPath); err != nil {
		t.Fatalf("trailing whitespace should pass, got %v", err)
	}

	// Trailing second JSON object must fail closed.
	twoObjPath := filepath.Join(dir, "two.json")
	if err := os.WriteFile(twoObjPath, []byte(valid+`{"extra":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifestFile(twoObjPath); !errors.Is(err, ErrTrailingManifestData) {
		t.Fatalf("trailing JSON object expected ErrTrailingManifestData, got %v", err)
	}

	// Trailing non-JSON garbage must fail closed.
	garbagePath := filepath.Join(dir, "garbage.json")
	if err := os.WriteFile(garbagePath, []byte(valid+" trailing-garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifestFile(garbagePath); !errors.Is(err, ErrTrailingManifestData) {
		t.Fatalf("trailing garbage expected ErrTrailingManifestData, got %v", err)
	}
}

func TestParseVPQNStatusJSONDeterministicOrder(t *testing.T) {
	sample := `{
  "Peer": {
    "k4": {"HostName": "zulu-box", "Online": true, "TailscaleIPs": ["100.64.0.4"]},
    "k2": {"HostName": "alpha-box", "Online": true, "TailscaleIPs": ["100.64.0.1"]},
    "k3": {"HostName": "mike-box", "Online": true, "TailscaleIPs": ["100.64.0.3"]},
    "k1": {"HostName": "bravo-box", "Online": true, "TailscaleIPs": ["100.64.0.2"]}
  }
}`
	want := []string{"alpha-box", "bravo-box", "mike-box", "zulu-box"}
	for iter := 0; iter < 25; iter++ {
		reg, err := ParseVPQNStatusJSON([]byte(sample), 8443)
		if err != nil {
			t.Fatalf("iter %d ParseVPQNStatusJSON: %v", iter, err)
		}
		peers := reg.Peers()
		if len(peers) != len(want) {
			t.Fatalf("iter %d len=%d want=%d", iter, len(peers), len(want))
		}
		for i, w := range want {
			if peers[i].NodeID != w {
				t.Fatalf("iter %d index %d got %q want %q", iter, i, peers[i].NodeID, w)
			}
		}
	}
}

func TestRegistryCheckPeerScopeFailClosed(t *testing.T) {
	var nilReg *Registry
	if err := nilReg.CheckPeerScope("node-a", "exec.readonly"); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("nil registry expected ErrPeerNotFound, got %v", err)
	}
	reg, err := BuildRegistry(Manifest{
		Version: 1,
		Peers: []Peer{
			{
				Name:          "friendly-a",
				NodeID:        "node-a",
				Addr:          "100.64.0.10:8443",
				AllowedScopes: []string{"exec.readonly", "fs.read"},
			},
			{
				Name:   "empty-scopes",
				NodeID: "node-empty",
				Addr:   "100.64.0.11:8443",
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRegistry: %v", err)
	}
	if err := reg.CheckPeerScope("node-a", "exec.readonly"); err != nil {
		t.Fatalf("expected allowed scope, got %v", err)
	}
	if err := reg.CheckPeerScope("friendly-a", "exec.readonly"); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("CheckPeerScope must require exact NodeID, not short name, got %v", err)
	}
	if err := reg.CheckPeerScope("unknown-node", "exec.readonly"); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("unknown node expected ErrPeerNotFound, got %v", err)
	}
	if err := reg.CheckPeerScope("node-a", "fs.put"); !errors.Is(err, ErrScopeNotPermitted) {
		t.Fatalf("unlisted scope expected ErrScopeNotPermitted, got %v", err)
	}
	if err := reg.CheckPeerScope("node-empty", "exec.readonly"); !errors.Is(err, ErrScopeNotPermitted) {
		t.Fatalf("empty allowed_scopes must fail closed, got %v", err)
	}
}

func TestValidatePeerAddrLoopbackIsExactly127001Or1(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:9443": true, "[::1]:9443": true, "100.64.0.7:9443": true, "127.0.0.2:9443": false, "[::ffff:127.0.0.1]:9443": false} {
		if got := ValidatePeerAddr(addr) == nil; got != want {
			t.Errorf("ValidatePeerAddr(%q) accepted=%v, want %v", addr, got, want)
		}
	}
}
