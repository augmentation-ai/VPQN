// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package adb implements native Auto-ADB over VPQN with strict loopback-only
// proxy binding (127.0.0.1:<ephemeral>), zero exposed Wi-Fi :5555, scoped
// adb.* capability enforcement, 60-second APK/command-hash biometric step-up,
// and immutable chained audit logging.
package adb

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/netaddr"
)

var (
	ErrNonLoopbackRefused = errors.New("adb: non-loopback bind address refused (loopback 127.0.0.1 or ::1 only)")
	ErrForbiddenPort      = errors.New("adb: port 22 and Wi-Fi ADB port 5555 are refused")
	ErrDeviceNotFound     = errors.New("adb: device alias not registered on VPQN")
	ErrInvalidScope       = errors.New("adb: scope is not an adb.* capability")
	ErrBiometricRequired  = errors.New("adb: biometric step-up assertion required for destructive adb scope")
	ErrMissingTargetHash  = errors.New("adb: APK or command SHA-256 hash required for biometric-gated adb scope")
)

// DeviceEntry maps a human-friendly alias (e.g. "phone-a", "phone-b") to a VPQN peer.
type DeviceEntry struct {
	Alias    string `json:"alias"`
	NodeID   string `json:"node_id"`
	Endpoint string `json:"endpoint"`
}

// DeviceRegistry stores VPQN-authenticated Android targets for zero-USB Auto-ADB.
type DeviceRegistry struct {
	mu      sync.RWMutex
	devices map[string]DeviceEntry
}

// NewDeviceRegistry returns an empty VPQN Auto-ADB registry.
func NewDeviceRegistry() *DeviceRegistry {
	return &DeviceRegistry{devices: make(map[string]DeviceEntry)}
}

func isStrictLowerHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Register adds or updates a VPQN Android device peer, refusing port 22 and Wi-Fi :5555.
func (r *DeviceRegistry) Register(alias, nodeID, endpoint string) error {
	if r == nil {
		return errors.New("adb: device registry is nil")
	}
	for i := 0; i < len(alias); i++ {
		if alias[i] < 0x20 || alias[i] == 0x7f {
			return errors.New("adb: control character in device alias")
		}
	}
	if alias == "" || strings.TrimSpace(alias) != alias {
		return errors.New("adb: device alias is empty or has outer whitespace")
	}
	if len(alias) > 64 {
		return errors.New("adb: device alias exceeds 64 byte limit")
	}
	for i := 0; i < len(endpoint); i++ {
		if endpoint[i] < 0x20 || endpoint[i] == 0x7f {
			return errors.New("adb: control character in endpoint")
		}
	}
	if err := cert.ValidateNodeID(nodeID); err != nil {
		return err
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("adb: invalid endpoint %q: %w", endpoint, err)
	}
	if strings.TrimSpace(host) == "" || strings.ContainsAny(host, "@/?# \t") {
		return fmt.Errorf("adb: invalid endpoint host in %q", endpoint)
	}
	if !isDigitsOnly(portStr) {
		return fmt.Errorf("adb: invalid endpoint port %q", portStr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("adb: invalid endpoint port %q", portStr)
	}
	if port == 22 || port == 5555 {
		return fmt.Errorf("%w: endpoint %q", ErrForbiddenPort, endpoint)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.devices == nil {
		r.devices = make(map[string]DeviceEntry)
	}
	r.devices[alias] = DeviceEntry{
		Alias:    alias,
		NodeID:   nodeID,
		Endpoint: endpoint,
	}
	return nil
}

// Resolve returns the registered VPQN peer entry for alias.
func (r *DeviceRegistry) Resolve(alias string) (DeviceEntry, error) {
	if r == nil {
		return DeviceEntry{}, errors.New("adb: device registry is nil")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.devices[alias]
	if !ok {
		return DeviceEntry{}, fmt.Errorf("%w: %q", ErrDeviceNotFound, alias)
	}
	return e, nil
}

// List returns all registered VPQN Android devices sorted by alias.
func (r *DeviceRegistry) List() []DeviceEntry {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]DeviceEntry, 0, len(r.devices))
	for _, e := range r.devices {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Alias < out[j].Alias })
	return out
}

// PolicyRequest describes one Auto-ADB operation subject to capability + biometric policy.
type PolicyRequest struct {
	Token        capability.Token
	CallerNodeID string
	TargetNodeID string
	Scope        string
	Action       string
	TargetSHA256 string
	Biometric    *biometric.Assertion
}

// PolicyGate enforces scoped adb.* capabilities, 60s biometric step-up for
// adb.install and adb.shell, and chained audit receipts for every decision.
type PolicyGate struct {
	IssuerPub   ed25519.PublicKey
	BioVerifier *biometric.Verifier
	Audit       *audit.Logger
	NowFn       func() time.Time
}

func (g *PolicyGate) now() time.Time {
	if g != nil && g.NowFn != nil {
		return g.NowFn().UTC()
	}
	return time.Now().UTC()
}

func (g *PolicyGate) record(req PolicyRequest, decision, reason string) error {
	if g == nil || g.Audit == nil {
		return nil
	}
	bioID := ""
	if req.Biometric != nil {
		bioID = req.Biometric.KeyID
	}
	_, err := g.Audit.Append(audit.Entry{
		CallerNodeID: req.CallerNodeID,
		TargetNodeID: req.TargetNodeID,
		Principal:    req.Token.Principal,
		Scope:        req.Scope,
		Action:       req.Action,
		TargetSHA256: req.TargetSHA256,
		BiometricID:  bioID,
		Decision:     decision,
		Reason:       reason,
	})
	return err
}

// Authorize validates an Auto-ADB request and appends an immutable audit receipt.
func (g *PolicyGate) Authorize(req PolicyRequest) error {
	if g == nil {
		return errors.New("adb: policy gate is nil")
	}
	if !strings.HasPrefix(req.Scope, "adb.") || !capability.IsValidScope(req.Scope) {
		_ = g.record(req, "DENY", ErrInvalidScope.Error())
		return fmt.Errorf("%w: %q", ErrInvalidScope, req.Scope)
	}
	if len(req.Action) > 4096 {
		_ = g.record(req, "DENY", "adb: action exceeds 4096 byte limit")
		return errors.New("adb: action exceeds 4096 byte limit")
	}
	if req.TargetSHA256 != "" && !isStrictLowerHex64(req.TargetSHA256) {
		_ = g.record(req, "DENY", "adb: target_sha256 must be lowercase 64-hex")
		return errors.New("adb: target_sha256 must be lowercase 64-hex")
	}
	for i := 0; i < len(req.Action); i++ {
		if req.Action[i] < 0x20 || req.Action[i] == 0x7f {
			_ = g.record(req, "DENY", "adb: action contains control character")
			return errors.New("adb: action contains control character")
		}
	}
	if err := req.Token.Verify(g.IssuerPub, g.now(), req.CallerNodeID, req.TargetNodeID, req.Scope); err != nil {
		_ = g.record(req, "DENY", err.Error())
		return err
	}
	if capability.RequiresBiometric(req.Scope) {
		if req.TargetSHA256 == "" {
			_ = g.record(req, "DENY", ErrMissingTargetHash.Error())
			return ErrMissingTargetHash
		}
		if req.Biometric == nil || g.BioVerifier == nil {
			_ = g.record(req, "DENY", ErrBiometricRequired.Error())
			return ErrBiometricRequired
		}
		if err := g.BioVerifier.Verify(*req.Biometric, req.Scope, req.CallerNodeID, req.TargetNodeID, req.TargetSHA256); err != nil {
			_ = g.record(req, "DENY", err.Error())
			return err
		}
	}
	if err := g.record(req, "ALLOW", "ok"); err != nil {
		return err
	}
	return nil
}

// ValidateLoopbackBind strictly requires a loopback IP (127.0.0.1 or ::1) and
// forbids ports 22 and 5555.
func ValidateLoopbackBind(addr string) error {
	if strings.TrimSpace(addr) != addr || addr == "" {
		return fmt.Errorf("%w: empty or whitespace-padded address %q", ErrNonLoopbackRefused, addr)
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return fmt.Errorf("%w: control character in address %q", ErrNonLoopbackRefused, addr)
		}
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNonLoopbackRefused, err)
	}
	if !netaddr.IsStrictLoopbackHost(host) {
		return fmt.Errorf("%w: host %q", ErrNonLoopbackRefused, host)
	}
	if !isDigitsOnly(portStr) {
		return fmt.Errorf("adb: invalid bind port %q", portStr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("adb: invalid bind port %q", portStr)
	}
	if port == 22 || port == 5555 {
		return fmt.Errorf("%w: port %d", ErrForbiddenPort, port)
	}
	return nil
}

// LoopbackProxy binds exclusively on loopback (e.g. 127.0.0.1:0) and forwards
// each local ADB client stream through a PQ-mTLS remote dialer.
type LoopbackProxy struct {
	ln         net.Listener
	dialRemote func(ctx context.Context) (net.Conn, error)
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	connsTotal atomic.Int64
}

// StartLoopbackProxy validates listenAddr as loopback-only, listens, and starts proxying.
func StartLoopbackProxy(listenAddr string, dialRemote func(ctx context.Context) (net.Conn, error)) (*LoopbackProxy, error) {
	if dialRemote == nil {
		return nil, errors.New("adb: dialRemote callback required")
	}
	if err := ValidateLoopbackBind(listenAddr); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &LoopbackProxy{
		ln:         ln,
		dialRemote: dialRemote,
		ctx:        ctx,
		cancel:     cancel,
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

// Addr returns the bound loopback address (e.g. 127.0.0.1:41823).
func (p *LoopbackProxy) Addr() string {
	if p == nil || p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

// ConnectionsTotal returns the total number of accepted local ADB streams.
func (p *LoopbackProxy) ConnectionsTotal() int64 {
	if p == nil {
		return 0
	}
	return p.connsTotal.Load()
}

// Close shuts down the loopback listener and waits for active streams to finish.
func (p *LoopbackProxy) Close() error {
	if p == nil {
		return errors.New("adb: loopback proxy is nil")
	}
	if p.cancel != nil {
		p.cancel()
	}
	var err error
	if p.ln != nil {
		err = p.ln.Close()
	}
	p.wg.Wait()
	return err
}

func (p *LoopbackProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		localConn, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.connsTotal.Add(1)
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			p.handleConn(c)
		}(localConn)
	}
}

func (p *LoopbackProxy) handleConn(localConn net.Conn) {
	if localConn == nil {
		return
	}
	defer localConn.Close()
	if p == nil || p.dialRemote == nil {
		return
	}
	ctx := p.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	remoteConn, err := p.dialRemote(ctx)
	if err != nil || remoteConn == nil {
		return
	}
	defer remoteConn.Close()

	BridgeContext(ctx, localConn, remoteConn, DrainGrace)
}
