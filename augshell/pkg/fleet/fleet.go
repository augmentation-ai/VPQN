// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package fleet implements clean-room VPQN peer discovery and verified fleet
// manifest resolution for AugShell. It enforces strict VPQN overlay addressing
// (100.64.0.0/10 CGNAT or loopback for local lab tests), refuses port 22
// (OpenSSH break-glass) and port 5555 (Wi-Fi ADB), and validates node IDs and
// capability scopes fail-closed.
package fleet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/netaddr"
)

const (
	MaxManifestBytes   = 1 * 1024 * 1024
	MaxStatusJSONBytes = 16 * 1024 * 1024
	DefaultPort        = 8443
)

var (
	vpqnOverlayPrefix = netip.MustParsePrefix("100.64.0.0/10")

	ErrSymlinkRefused       = errors.New("fleet: symlink manifest path refused")
	ErrHardlinkRefused      = errors.New("fleet: hardlinked manifest path refused")
	ErrNotRegularFile       = errors.New("fleet: manifest path must be a regular file")
	ErrManifestTooLarge     = errors.New("fleet: manifest exceeds maximum allowed size")
	ErrDisallowedAddr       = errors.New("fleet: address must be VPQN 100.64.0.0/10 or loopback and never port 22/5555")
	ErrDuplicatePeer        = errors.New("fleet: duplicate peer name or node_id")
	ErrPeerNotFound         = errors.New("fleet: peer not found in fleet registry")
	ErrInvalidPeer          = errors.New("fleet: invalid peer definition")
	ErrScopeNotPermitted    = errors.New("fleet: scope not permitted by peer fleet policy")
	ErrTrailingManifestData = errors.New("fleet: unexpected trailing data after manifest JSON")
)

// Peer describes one AugShell target host reachable over VPQN.
type Peer struct {
	Name          string   `json:"name"`
	NodeID        string   `json:"node_id"`
	Addr          string   `json:"addr"`
	Role          string   `json:"role,omitempty"`
	AllowedScopes []string `json:"allowed_scopes,omitempty"`
}

// Manifest is a verified collection of VPQN fleet peers.
type Manifest struct {
	Version int    `json:"version"`
	Peers   []Peer `json:"peers"`
}

// Registry holds validated peers indexed by both short name and node ID.
type Registry struct {
	peers  []Peer
	byName map[string]Peer
	byNode map[string]Peer
}

// ValidatePeerAddr enforces VPQN overlay (100.64.0.0/10) or loopback IP
// addressing (loopback means exactly 127.0.0.1 or ::1) and strictly refuses port 22 (OpenSSH) and port 5555 (Wi-Fi ADB).
func ValidatePeerAddr(addr string) error {
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return fmt.Errorf("%w: control char in address", ErrDisallowedAddr)
		}
	}
	if strings.TrimSpace(addr) != addr || addr == "" {
		return fmt.Errorf("%w: empty or whitespace-padded address", ErrDisallowedAddr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDisallowedAddr, err)
	}
	if portStr == "" {
		return fmt.Errorf("%w: invalid port %q", ErrDisallowedAddr, portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return fmt.Errorf("%w: invalid port %q", ErrDisallowedAddr, portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("%w: invalid port %q", ErrDisallowedAddr, portStr)
	}
	if port == 22 || port == 5555 {
		return fmt.Errorf("%w: port %d forbidden", ErrDisallowedAddr, port)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: host must be numeric IP, got %q", ErrDisallowedAddr, host)
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return fmt.Errorf("%w: disallowed IP %s", ErrDisallowedAddr, ip)
	}
	if !netaddr.IsStrictLoopbackHost(host) && !vpqnOverlayPrefix.Contains(ip) {
		return fmt.Errorf("%w: IP %s outside 100.64.0.0/10 and loopback", ErrDisallowedAddr, ip)
	}
	return nil
}

// ValidatePeer checks all security invariants on a single Peer record.
func ValidatePeer(p Peer) error {
	if p.Name == "" || len(p.Name) > 64 || strings.TrimSpace(p.Name) != p.Name || strings.ContainsAny(p.Name, " \t\r\n/\\") {
		return fmt.Errorf("%w: bad peer name %q", ErrInvalidPeer, p.Name)
	}
	for i := 0; i < len(p.Name); i++ {
		if p.Name[i] < 0x20 || p.Name[i] == 0x7f {
			return fmt.Errorf("%w: control char in peer name", ErrInvalidPeer)
		}
	}
	if len(p.Role) > 64 || strings.TrimSpace(p.Role) != p.Role {
		return fmt.Errorf("%w: bad peer role %q", ErrInvalidPeer, p.Role)
	}
	for i := 0; i < len(p.Role); i++ {
		if p.Role[i] < 0x20 || p.Role[i] == 0x7f {
			return fmt.Errorf("%w: control char in peer role", ErrInvalidPeer)
		}
	}
	if err := cert.ValidateNodeID(p.NodeID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPeer, err)
	}
	if err := ValidatePeerAddr(p.Addr); err != nil {
		return err
	}
	seenScopes := make(map[string]struct{}, len(p.AllowedScopes))
	for _, sc := range p.AllowedScopes {
		if !capability.IsValidScope(sc) {
			return fmt.Errorf("%w: unknown scope %q", ErrInvalidPeer, sc)
		}
		if _, dup := seenScopes[sc]; dup {
			return fmt.Errorf("%w: duplicate scope %q", ErrInvalidPeer, sc)
		}
		seenScopes[sc] = struct{}{}
	}
	return nil
}

func clonePeer(p Peer) Peer {
	if p.AllowedScopes != nil {
		p.AllowedScopes = append([]string(nil), p.AllowedScopes...)
	}
	return p
}

// BuildRegistry validates a Manifest and constructs an indexed Registry.
func BuildRegistry(m Manifest) (*Registry, error) {
	if m.Version != 1 {
		return nil, fmt.Errorf("%w: unsupported manifest version %d", ErrInvalidPeer, m.Version)
	}
	if len(m.Peers) == 0 {
		return nil, fmt.Errorf("%w: fleet manifest must contain at least one peer", ErrInvalidPeer)
	}
	r := &Registry{
		peers:  make([]Peer, 0, len(m.Peers)),
		byName: make(map[string]Peer, len(m.Peers)),
		byNode: make(map[string]Peer, len(m.Peers)),
	}
	for _, p := range m.Peers {
		if err := ValidatePeer(p); err != nil {
			return nil, err
		}
		p = clonePeer(p)
		keyName := strings.ToLower(strings.TrimSpace(p.Name))
		if _, dup := r.byName[keyName]; dup {
			return nil, fmt.Errorf("%w: name=%q", ErrDuplicatePeer, p.Name)
		}
		if _, dup := r.byNode[p.NodeID]; dup {
			return nil, fmt.Errorf("%w: node_id=%q", ErrDuplicatePeer, p.NodeID)
		}
		r.peers = append(r.peers, p)
		r.byName[keyName] = p
		r.byNode[p.NodeID] = p
	}
	return r, nil
}

// Resolve looks up a peer by short name (case-insensitive) or exact NodeID.
func (r *Registry) Resolve(nameOrNodeID string) (Peer, error) {
	if r == nil {
		return Peer{}, ErrPeerNotFound
	}
	if nameOrNodeID == "" || strings.TrimSpace(nameOrNodeID) != nameOrNodeID {
		return Peer{}, fmt.Errorf("%w: %q", ErrPeerNotFound, nameOrNodeID)
	}
	for i := 0; i < len(nameOrNodeID); i++ {
		if nameOrNodeID[i] < 0x20 || nameOrNodeID[i] == 0x7f {
			return Peer{}, fmt.Errorf("%w: %q", ErrPeerNotFound, nameOrNodeID)
		}
	}
	if p, ok := r.byNode[nameOrNodeID]; ok {
		return clonePeer(p), nil
	}
	if p, ok := r.byName[strings.ToLower(nameOrNodeID)]; ok {
		return clonePeer(p), nil
	}
	return Peer{}, fmt.Errorf("%w: %q", ErrPeerNotFound, nameOrNodeID)
}

// CheckPeerScope enforces daemon-side fleet policy for an authenticated caller
// NodeID and requested capability scope. Lookup uses exact verified NodeID
// (fail-closed for unknown peers or empty/unlisted AllowedScopes).
func (r *Registry) CheckPeerScope(nodeID, scope string) error {
	if r == nil {
		return ErrPeerNotFound
	}
	if nodeID == "" || strings.TrimSpace(nodeID) != nodeID {
		return fmt.Errorf("%w: node_id=%q", ErrPeerNotFound, nodeID)
	}
	for i := 0; i < len(nodeID); i++ {
		if nodeID[i] < 0x20 || nodeID[i] == 0x7f {
			return fmt.Errorf("%w: node_id=%q", ErrPeerNotFound, nodeID)
		}
	}
	p, ok := r.byNode[nodeID]
	if !ok {
		return fmt.Errorf("%w: node_id=%q", ErrPeerNotFound, nodeID)
	}
	if !capability.IsValidScope(scope) {
		return fmt.Errorf("%w: invalid scope %q", ErrScopeNotPermitted, scope)
	}
	for _, allowed := range p.AllowedScopes {
		if allowed == scope {
			return nil
		}
	}
	return fmt.Errorf("%w: node_id=%q scope=%q", ErrScopeNotPermitted, nodeID, scope)
}

// Peers returns a defensive copy of all registered peers.
func (r *Registry) Peers() []Peer {
	if r == nil {
		return nil
	}
	out := make([]Peer, len(r.peers))
	for i, p := range r.peers {
		out[i] = clonePeer(p)
	}
	return out
}

// LoadManifestFile reads and validates a JSON fleet manifest from path,
// refusing symlinks, hardlinks (nlink != 1), non-regular files, and >1 MiB inputs.
func rejectDuplicateJSONKeys(raw []byte) error {
	return rejectDuplicateJSONKeysOpts(raw, false)
}

func rejectDuplicateJSONKeysOpts(raw []byte, allowPeerMapCase bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := scanJSONNoDup(dec, tok, allowPeerMapCase, false, 0); err != nil {
		return err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return fmt.Errorf("%w: %v", ErrTrailingManifestData, err)
		}
		return fmt.Errorf("%w: unexpected trailing token %v", ErrTrailingManifestData, extra)
	}
	return nil
}

const maxJSONDepth = 64

func scanJSONNoDup(dec *json.Decoder, tok json.Token, allowPeerMapCase, isPeerMap bool, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds maximum %d", maxJSONDepth)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := kt.(string)
			if !ok {
				return errors.New("expected string JSON key")
			}
			if _, dup := seen[k]; dup {
				return fmt.Errorf("duplicate JSON key %q", k)
			}
			seen[k] = struct{}{}
			if !isPeerMap {
				lk := strings.ToLower(k)
				if _, dup := seenFold[lk]; dup {
					return fmt.Errorf("duplicate JSON key (case-folded) %q", k)
				}
				seenFold[lk] = struct{}{}
			}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			childPeerMap := allowPeerMapCase && depth == 0 && strings.EqualFold(k, "Peer")
			if err := scanJSONNoDup(dec, vt, allowPeerMapCase, childPeerMap, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanJSONNoDup(dec, vt, allowPeerMapCase, false, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

func LoadManifestFile(path string) (*Registry, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("fleet: invalid manifest path")
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return nil, errors.New("fleet: invalid manifest path")
		}
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlinkRefused
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNotRegularFile
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return nil, ErrHardlinkRefused
	}
	if fi.Size() > MaxManifestBytes {
		return nil, ErrManifestTooLarge
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() {
		return nil, ErrNotRegularFile
	}
	if st, ok := stat.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return nil, ErrHardlinkRefused
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxManifestBytes {
		return nil, ErrManifestTooLarge
	}
	if err := rejectDuplicateJSONKeysOpts(raw, true); err != nil {
		return nil, err
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, ErrTrailingManifestData
		}
		return nil, fmt.Errorf("%w: %v", ErrTrailingManifestData, err)
	}
	return BuildRegistry(m)
}

// vpqnStatusPayload models the minimal peer subset of `vpqn status --json`.
type vpqnStatusPayload struct {
	Peer map[string]struct {
		HostName     string   `json:"HostName"`
		Online       bool     `json:"Online"`
		TailscaleIPs []string `json:"TailscaleIPs"`
	} `json:"Peer"`
}

// ParseVPQNStatusJSON discovers online VPQN peers from `vpqn status --json`
// output, binding each peer to port (never 22 or 5555) over its 100.64.0.0/10 IP.
func ParseVPQNStatusJSON(raw []byte, port int) (*Registry, error) {
	if port <= 0 || port > 65535 || port == 22 || port == 5555 {
		return nil, fmt.Errorf("%w: invalid discovery port %d", ErrDisallowedAddr, port)
	}
	if len(raw) > MaxStatusJSONBytes {
		return nil, fmt.Errorf("%w: status JSON exceeds %d byte limit", ErrManifestTooLarge, MaxStatusJSONBytes)
	}
	if err := rejectDuplicateJSONKeysOpts(raw, true); err != nil {
		return nil, err
	}
	var st vpqnStatusPayload
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	var peers []Peer
	for _, info := range st.Peer {
		if !info.Online || strings.TrimSpace(info.HostName) == "" {
			continue
		}
		var overlayIP string
		for _, ipStr := range info.TailscaleIPs {
			ip, err := netip.ParseAddr(strings.TrimSpace(ipStr))
			if err == nil && ip.Is4() && vpqnOverlayPrefix.Contains(ip) {
				overlayIP = ip.String()
				break
			}
		}
		if overlayIP == "" {
			continue
		}
		cleanID := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(info.HostName)), ".")
		if err := cert.ValidateNodeID(cleanID); err != nil {
			continue
		}
		peers = append(peers, Peer{
			Name:          cleanID,
			NodeID:        cleanID,
			Addr:          net.JoinHostPort(overlayIP, strconv.Itoa(port)),
			AllowedScopes: []string{capability.ScopeExecReadonly, capability.ScopeFSRead, capability.ScopeSvcStatus},
		})
	}
	sort.Slice(peers, func(i, j int) bool {
		return peers[i].NodeID < peers[j].NodeID
	})
	return BuildRegistry(Manifest{Version: 1, Peers: peers})
}
