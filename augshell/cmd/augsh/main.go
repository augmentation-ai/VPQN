// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Command augsh is the AugShell Phase 5 client CLI for post-quantum mTLS
// remote execution, resumable delta-dedupe transfer, biometric payload hashing,
// audit chain verification, and native Auto-ADB over VPQN.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/augmentation-ai/augshell/pkg/adb"
	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/fleet"
	"github.com/augmentation-ai/augshell/pkg/netaddr"
	"github.com/augmentation-ai/augshell/pkg/pq"
	"github.com/augmentation-ai/augshell/pkg/proto"
	"github.com/augmentation-ai/augshell/pkg/sandbox"
	"github.com/augmentation-ai/augshell/pkg/transfer"
	"github.com/augmentation-ai/augshell/pkg/vault"
)

const version = "0.2.0"

func usage(w io.Writer) {
	if w == nil {
		return
	}
	fmt.Fprintln(w, "augsh - AugShell Phase 5 CLI (AGPL-3.0-or-later)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  augsh version")
	fmt.Fprintln(w, "  augsh info")
	fmt.Fprintln(w, "  augsh whoami <peer flags>")
	fmt.Fprintln(w, "  augsh run <peer flags> [--scope exec.readonly] -- <argv...>")
	fmt.Fprintln(w, "  augsh exec <peer flags> [--scope exec.readonly] -- <argv...>")
	fmt.Fprintln(w, "  augsh transfer <peer flags> --src <local-path> --dest <rel-path> [--scope fs.put]")
	fmt.Fprintln(w, "  augsh adb <peer flags> --action <logcat|dumpsys|install|shell> [--listen 127.0.0.1:0]")
	fmt.Fprintln(w, "  augsh hash-cmd <argv...>")
	fmt.Fprintln(w, "  augsh hash-file <path>")
	fmt.Fprintln(w, "  augsh hash-blake3 <path>")
	fmt.Fprintln(w, "  augsh transfer-plan <path>")
	fmt.Fprintln(w, "  augsh fleet-check <fleet.json>")
	fmt.Fprintln(w, "  augsh sandbox-check <argv...>")
	fmt.Fprintln(w, "  augsh audit-verify <audit.jsonl>")
	fmt.Fprintln(w, "  augsh cert-demo [node-id]")
}

type peerFlagValues struct {
	fleetPath      string
	peerName       string
	addr           string
	serverID       string
	nodeID         string
	principal      string
	vaultUnix      string
	vaultURL       string
	vaultTokenFile string
	caCertPath     string
	issuerPubSpec  string
	bioPubSpec     string
	bioKeyID       string
	certPath       string
	keyPath        string
	tokenFile      string
	bioFile        string
	bioApprove     bool
	timeout        time.Duration
}

func registerPeerFlags(fs *flag.FlagSet, v *peerFlagValues) {
	fs.StringVar(&v.fleetPath, "fleet", "", "fleet.json peer manifest path")
	fs.StringVar(&v.peerName, "peer", "", "peer name or node_id in fleet manifest")
	fs.StringVar(&v.addr, "addr", "", "direct target VPQN/loopback host:port (never port 22 or 5555)")
	fs.StringVar(&v.serverID, "server-id", "", "expected remote SPIFFE node ID")
	fs.StringVar(&v.nodeID, "node-id", "augsh-client", "local caller SPIFFE node ID")
	fs.StringVar(&v.principal, "principal", "operator", "operator/agent principal when minting vault tokens")
	fs.StringVar(&v.vaultUnix, "vault-unix", "", "AF_UNIX socket path to augvaultd broker")
	fs.StringVar(&v.vaultURL, "vault-url", "", "plain http://127.0.0.1 or http://[::1] URL to the augvaultd broker (https is refused)")
	fs.StringVar(&v.vaultTokenFile, "vault-token-file", "", "0600/0400 file containing augvaultd bearer token")
	fs.StringVar(&v.caCertPath, "ca-cert", "", "pinned coordinator CA PEM file (required with a vault: trust is never taken from the vault)")
	fs.StringVar(&v.issuerPubSpec, "issuer-pub", "", "pinned capability-issuer Ed25519 public key, 64-hex or a file (required with a vault)")
	fs.StringVar(&v.bioPubSpec, "bio-pub", "", "pinned biometric-approver Ed25519 public key, 64-hex or a file (optional)")
	fs.StringVar(&v.bioKeyID, "bio-key-id", "augshell-bio", "key id of the pinned biometric approver")
	fs.StringVar(&v.certPath, "cert", "", "client leaf certificate PEM (static CA mode)")
	fs.StringVar(&v.keyPath, "key", "", "0600/0400 client leaf private key PEM (static CA mode)")
	fs.StringVar(&v.tokenFile, "token-file", "", "0600/0400 pre-issued capability token JSON file")
	fs.StringVar(&v.bioFile, "bio-file", "", "0600/0400 pre-issued biometric assertion JSON file")
	fs.BoolVar(&v.bioApprove, "bio-approve", false, "request 60s hardware biometric step-up via augvaultd")
	fs.DurationVar(&v.timeout, "timeout", 30*time.Second, "RPC / dial timeout")
}

type remoteSession struct {
	addr         string
	serverNodeID string
	callerNodeID string
	client       *proto.Client
	vaultClient  *vault.Client
	issuerPub    ed25519.PublicKey
	vals         peerFlagValues
}

func validatePeerPathFlag(name, val string) error {
	if len(val) > 4096 {
		return fmt.Errorf("%s exceeds 4096 byte limit", name)
	}
	if strings.TrimSpace(val) != val {
		return fmt.Errorf("%s must not have outer whitespace", name)
	}
	for i := 0; i < len(val); i++ {
		if val[i] < 0x20 || val[i] == 0x7f {
			return fmt.Errorf("%s contains control character", name)
		}
	}
	return nil
}

func resolveRemoteSession(ctx context.Context, v peerFlagValues, scopes []string) (*remoteSession, error) {
	if err := cert.ValidateNodeID(v.nodeID); err != nil {
		return nil, err
	}
	if v.timeout < 0 {
		return nil, errors.New("--timeout must not be negative")
	}
	for _, pf := range []struct{ name, val string }{
		{"--fleet", v.fleetPath},
		{"--vault-unix", v.vaultUnix},
		{"--vault-url", v.vaultURL},
		{"--vault-token-file", v.vaultTokenFile},
		{"--ca-cert", v.caCertPath},
		{"--cert", v.certPath},
		{"--key", v.keyPath},
		{"--token-file", v.tokenFile},
		{"--bio-file", v.bioFile},
	} {
		if pf.val != "" {
			if err := validatePeerPathFlag(pf.name, pf.val); err != nil {
				return nil, err
			}
		}
	}
	if v.bioKeyID != "" {
		if len(v.bioKeyID) > 128 {
			return nil, errors.New("--bio-key-id exceeds 128 byte limit")
		}
		if strings.TrimSpace(v.bioKeyID) == "" || strings.ContainsAny(v.bioKeyID, "\x00\r\n\t ") {
			return nil, errors.New("--bio-key-id must not be blank or contain whitespace/control characters")
		}
		for i := 0; i < len(v.bioKeyID); i++ {
			if v.bioKeyID[i] < 0x20 || v.bioKeyID[i] == 0x7f {
				return nil, errors.New("--bio-key-id must not be blank or contain whitespace/control characters")
			}
		}
	}
	if v.addr != "" && strings.TrimSpace(v.addr) != v.addr {
		return nil, errors.New("--addr must not have outer whitespace")
	}
	if v.serverID != "" && strings.TrimSpace(v.serverID) != v.serverID {
		return nil, errors.New("--server-id must not have outer whitespace")
	}
	addr := v.addr
	serverID := v.serverID
	if v.fleetPath != "" {
		if v.peerName == "" {
			return nil, errors.New("--peer is required when --fleet is specified")
		}
		reg, err := fleet.LoadManifestFile(v.fleetPath)
		if err != nil {
			return nil, err
		}
		p, err := reg.Resolve(v.peerName)
		if err != nil {
			return nil, err
		}
		if addr == "" {
			addr = p.Addr
		}
		if serverID == "" {
			serverID = p.NodeID
		}
	}
	if addr == "" {
		return nil, errors.New("--addr or --fleet/--peer is required")
	}
	if err := proto.ValidateListenAddr(addr); err != nil {
		return nil, err
	}
	if err := cert.ValidateNodeID(serverID); err != nil {
		return nil, fmt.Errorf("--server-id invalid or missing: %w", err)
	}

	var (
		ca        *cert.CA
		prov      cert.CertProvider
		vc        *vault.Client
		issuerPub ed25519.PublicKey
		err       error
	)
	if v.vaultUnix != "" || v.vaultURL != "" {
		vc, err = vault.ResolveClient(v.vaultUnix, v.vaultURL, v.vaultTokenFile)
		if err != nil {
			return nil, err
		}
		if v.caCertPath == "" || v.issuerPubSpec == "" {
			return nil, errors.New("vault mode requires independent trust pins: pass --ca-cert and --issuer-pub (they are never taken from the vault)")
		}
		caPEM, err := vault.ReadTrustFile(v.caCertPath)
		if err != nil {
			return nil, fmt.Errorf("--ca-cert: %w", err)
		}
		ip, err := vault.ParseEd25519PubSpec(v.issuerPubSpec)
		if err != nil {
			return nil, fmt.Errorf("--issuer-pub: %w", err)
		}
		issuerPub = ed25519.PublicKey(ip)
		pins := vault.TrustPins{CACertPEM: caPEM, IssuerPub: issuerPub}
		if v.bioPubSpec != "" {
			bp, err := vault.ParseEd25519PubSpec(v.bioPubSpec)
			if err != nil {
				return nil, fmt.Errorf("--bio-pub: %w", err)
			}
			pins.BioPub, pins.BioKeyID = ed25519.PublicKey(bp), v.bioKeyID
		}
		if _, err := vc.FetchVerifiedCAInfo(ctx, pins); err != nil {
			return nil, err
		}
		ca, err = cert.LoadVerifyCA(caPEM, time.Now)
		if err != nil {
			return nil, err
		}
		prov, err = vault.NewAutoRotator(ctx, vc, ca, v.nodeID, 10*time.Minute, 2*time.Minute, scopes)
		if err != nil {
			return nil, err
		}
	} else {
		if v.caCertPath == "" || v.certPath == "" || v.keyPath == "" {
			return nil, errors.New("credentials required: pass --vault-unix/--vault-url + --vault-token-file OR --ca-cert/--cert/--key")
		}
		caPEM, err := vault.ReadTrustFile(v.caCertPath)
		if err != nil {
			return nil, err
		}
		ca, err = cert.LoadVerifyCA(caPEM, time.Now)
		if err != nil {
			return nil, err
		}
		certPEM, err := vault.ReadTrustFile(v.certPath)
		if err != nil {
			return nil, err
		}
		keyPEM, err := vault.ReadStrictSecretBytes(v.keyPath)
		if err != nil {
			return nil, fmt.Errorf("--key refused: %w", err)
		}
		prov, err = cert.NewStaticCertProvider(certPEM, keyPEM, ca, v.nodeID)
		if err != nil {
			return nil, err
		}
		if v.issuerPubSpec != "" {
			ip, err := vault.ParseEd25519PubSpec(v.issuerPubSpec)
			if err != nil {
				return nil, fmt.Errorf("--issuer-pub: %w", err)
			}
			issuerPub = ed25519.PublicKey(ip)
		}
	}

	return &remoteSession{
		addr:         addr,
		serverNodeID: serverID,
		callerNodeID: v.nodeID,
		vaultClient:  vc,
		issuerPub:    issuerPub,
		vals:         v,
		client: &proto.Client{
			CA:               ca,
			CertProvider:     prov,
			ExpectedServerID: serverID,
		},
	}, nil
}

func (rs *remoteSession) verifyToken(tok capability.Token, scope string) (capability.Token, error) {
	if rs == nil {
		return capability.Token{}, errors.New("remote session is nil")
	}
	if len(rs.issuerPub) == ed25519.PublicKeySize {
		if err := tok.Verify(rs.issuerPub, time.Now(), rs.callerNodeID, rs.serverNodeID, scope); err != nil {
			return capability.Token{}, fmt.Errorf("capability token rejected by the pinned issuer key: %w", err)
		}
	}
	return tok, nil
}

func unmarshalStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := scanNoDupKeysDepth(dec, tok, 0); err != nil {
		return err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return json.Unmarshal(raw, dst)
}

const maxJSONDepth = 64

func scanNoDupKeys(dec *json.Decoder, tok json.Token) error {
	return scanNoDupKeysDepth(dec, tok, 0)
}

func scanNoDupKeysDepth(dec *json.Decoder, tok json.Token, depth int) error {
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
			lk := strings.ToLower(k)
			if _, dup := seenFold[lk]; dup {
				return fmt.Errorf("duplicate JSON key (case-folded) %q", k)
			}
			seen[k] = struct{}{}
			seenFold[lk] = struct{}{}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := scanNoDupKeysDepth(dec, vt, depth+1); err != nil {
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
			if err := scanNoDupKeysDepth(dec, vt, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

func (rs *remoteSession) resolveToken(ctx context.Context, scope string) (capability.Token, error) {
	if rs == nil {
		return capability.Token{}, errors.New("remote session is nil")
	}
	if rs.vals.tokenFile != "" {
		raw, err := vault.ReadStrictSecretFile(rs.vals.tokenFile)
		if err != nil {
			return capability.Token{}, fmt.Errorf("--token-file refused: %w", err)
		}
		var tok capability.Token
		if err := unmarshalStrictJSON([]byte(raw), &tok); err != nil {
			return capability.Token{}, err
		}
		return rs.verifyToken(tok, scope)
	}
	if rs.vaultClient != nil {
		tok, err := rs.vaultClient.IssueToken(ctx, vault.IssueTokenRequest{
			Principal:    rs.vals.principal,
			NodeID:       rs.callerNodeID,
			TargetNodeID: rs.serverNodeID,
			Scopes:       []string{scope},
			TTLSeconds:   int(capability.MaxTokenTTL.Seconds()),
		})
		if err != nil {
			return capability.Token{}, err
		}
		return rs.verifyToken(tok, scope)
	}
	return capability.Token{}, errors.New("capability token required: pass --token-file or connect augvaultd")
}

func (rs *remoteSession) resolveBiometric(ctx context.Context, scope, targetSHA256, reason string) (*biometric.Assertion, error) {
	if rs == nil {
		return nil, errors.New("remote session is nil")
	}
	if !capability.RequiresBiometric(scope) {
		return nil, nil
	}
	if rs.vals.bioFile != "" {
		raw, err := vault.ReadStrictSecretFile(rs.vals.bioFile)
		if err != nil {
			return nil, fmt.Errorf("--bio-file refused: %w", err)
		}
		var a biometric.Assertion
		if err := unmarshalStrictJSON([]byte(raw), &a); err != nil {
			return nil, err
		}
		return &a, nil
	}
	if rs.vals.bioApprove {
		if rs.vaultClient == nil {
			return nil, errors.New("--bio-approve requires --vault-unix or --vault-url")
		}
		a, err := rs.vaultClient.RequestBiometricStepUp(ctx, vault.BiometricApproveRequest{
			Scope:        scope,
			CallerNodeID: rs.callerNodeID,
			TargetNodeID: rs.serverNodeID,
			TargetSHA256: targetSHA256,
			TTLSeconds:   int(biometric.MaxBiometricTTL.Seconds()),
			Reason:       reason,
		})
		if err != nil {
			return nil, err
		}
		return &a, nil
	}
	return nil, nil
}

func runWhoAmICMD(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var pv peerFlagValues
	registerPeerFlags(fs, &pv)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), pv.timeout)
	defer cancel()
	rs, err := resolveRemoteSession(ctx, pv, []string{capability.ScopeExecReadonly})
	if err != nil {
		fmt.Fprintf(stderr, "WHOAMI_REFUSED: %v\n", err)
		return 1
	}
	resp, err := rs.client.WhoAmI(ctx, rs.addr)
	if err != nil || !resp.OK {
		fmt.Fprintf(stderr, "WHOAMI_ERROR: err=%v resp=%s\n", err, resp.Error)
		return 1
	}
	fmt.Fprintf(stdout, "WHOAMI_OK server=%s caller=%s curve=%s\n", resp.ServerNodeID, resp.PeerNodeID, resp.PQCurve)
	return 0
}

func runExecCMD(name string, args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "augsh "+name+" - Scoped PQ-mTLS command execution (zero static keys, zero port 22)")
		fmt.Fprintln(stdout, "  - Routine: exec.readonly, svc.status")
		fmt.Fprintln(stdout, "  - Biometric step-up (<=60s exact argv SHA-256): exec.privileged, deploy.bundle")
		fmt.Fprintln(stdout, "  - Usage: augsh "+name+" --addr <host:port> --server-id <node> [--vault-unix|--ca-cert...] [--scope exec.readonly] -- <argv...>")
		return 0
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var pv peerFlagValues
	registerPeerFlags(fs, &pv)
	scope := fs.String("scope", capability.ScopeExecReadonly, "capability scope for execution")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	argv := fs.Args()
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "REFUSED: command argv required after '--'")
		return 2
	}
	norm, err := biometric.NormalizeCommand(argv)
	if err != nil {
		fmt.Fprintf(stderr, "REFUSED: %v\n", err)
		return 2
	}
	cmdHash := biometric.HashPayload([]byte(norm))

	ctx, cancel := context.WithTimeout(context.Background(), pv.timeout)
	defer cancel()
	rs, err := resolveRemoteSession(ctx, pv, []string{*scope})
	if err != nil {
		fmt.Fprintf(stderr, "EXEC_CONN_ERROR: %v\n", err)
		return 1
	}
	tok, err := rs.resolveToken(ctx, *scope)
	if err != nil {
		fmt.Fprintf(stderr, "EXEC_TOKEN_ERROR: %v\n", err)
		return 1
	}
	bio, err := rs.resolveBiometric(ctx, *scope, cmdHash, strings.Join(argv, " "))
	if err != nil {
		fmt.Fprintf(stderr, "EXEC_BIO_ERROR: %v\n", err)
		return 1
	}
	resp, err := rs.client.Exec(ctx, rs.addr, tok, bio, *scope, argv)
	if resp.Stdout != "" {
		_, _ = io.WriteString(stdout, resp.Stdout)
		if !strings.HasSuffix(resp.Stdout, "\n") {
			fmt.Fprintln(stdout)
		}
	}
	if err != nil || !resp.OK {
		msg := resp.Error
		if err != nil {
			msg = err.Error()
		}
		fmt.Fprintf(stderr, "EXEC_DENIED_OR_FAILED: %s (audit_seq=%d)\n", msg, resp.AuditSeq)
		if resp.ExitCode > 0 {
			return resp.ExitCode
		}
		return 1
	}
	fmt.Fprintf(stdout, "EXEC_OK server=%s scope=%s audit_seq=%d hash=%s\n", rs.serverNodeID, *scope, resp.AuditSeq, resp.AuditHash)
	return 0
}

func runTransferCMD(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "augsh transfer - Resumable chunked dual SHA-256 + BLAKE3-256 delta-dedupe + parallel multiplexed transfer")
		fmt.Fprintln(stdout, "  - 64 KiB deterministic content-addressed chunks verified by both SHA-256 and BLAKE3-256")
		fmt.Fprintln(stdout, "  - Mid-transfer Wi-Fi/5G drop resumes from missing chunks only")
		fmt.Fprintln(stdout, "  - Atomic rename after dual whole-file SHA-256 + BLAKE3-256 verification")
		fmt.Fprintln(stdout, "  - Usage: augsh transfer --addr <host:port> --server-id <node> --src <file> --dest <relpath> [--scope fs.put] [--bio-approve]")
		return 0
	}
	fs := flag.NewFlagSet("transfer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var pv peerFlagValues
	registerPeerFlags(fs, &pv)
	srcPath := fs.String("src", "", "local file path to transfer")
	destRel := fs.String("dest", "", "relative destination path under remote transfer root")
	scope := fs.String("scope", capability.ScopeFSPut, "transfer capability scope (fs.put or deploy.bundle)")
	workers := fs.Int("workers", 4, "parallel multiplexed chunk upload workers (1..8)")
	chunkSize := fs.Int("chunk-size", transfer.DefaultChunkSize, "chunk size in bytes")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *srcPath == "" || *destRel == "" {
		fmt.Fprintln(stderr, "REFUSED: --src and --dest are required")
		return 2
	}
	if *workers < 1 || *workers > 8 {
		fmt.Fprintf(stderr, "REFUSED: --workers must be in 1..8, got %d\n", *workers)
		return 2
	}
	if *chunkSize <= 0 || *chunkSize > transfer.MaxChunkSize {
		fmt.Fprintf(stderr, "REFUSED: --chunk-size must be in 1..%d, got %d\n", transfer.MaxChunkSize, *chunkSize)
		return 2
	}
	m, err := transfer.BuildManifest(*srcPath, *chunkSize)
	if err != nil {
		fmt.Fprintf(stderr, "TRANSFER_MANIFEST_ERROR: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), pv.timeout)
	defer cancel()
	rs, err := resolveRemoteSession(ctx, pv, []string{*scope})
	if err != nil {
		fmt.Fprintf(stderr, "TRANSFER_CONN_ERROR: %v\n", err)
		return 1
	}
	tok, err := rs.resolveToken(ctx, *scope)
	if err != nil {
		fmt.Fprintf(stderr, "TRANSFER_TOKEN_ERROR: %v\n", err)
		return 1
	}
	bio, err := rs.resolveBiometric(ctx, *scope, m.FileSHA256, "transfer:"+*destRel)
	if err != nil {
		fmt.Fprintf(stderr, "TRANSFER_BIO_ERROR: %v\n", err)
		return 1
	}
	resp, uploaded, err := rs.client.TransferFileParallel(ctx, rs.addr, tok, bio, *scope, *srcPath, *destRel, *chunkSize, *workers, 0)
	if err != nil || !resp.OK {
		msg := resp.Error
		if err != nil {
			msg = err.Error()
		}
		fmt.Fprintf(stderr, "TRANSFER_FAILED: %s (uploaded=%d audit_seq=%d)\n", msg, uploaded, resp.AuditSeq)
		return 1
	}
	fmt.Fprintf(stdout, "TRANSFER_OK dest=%s sha256=%s blake3=%s uploaded_chunks=%d audit_seq=%d\n",
		*destRel, resp.FileSHA256, resp.FileBLAKE3, uploaded, resp.AuditSeq)
	return 0
}

func validateLoopbackListen(addr string) error {
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return errors.New("invalid --listen: address contains control character")
		}
	}
	if strings.TrimSpace(addr) != addr || addr == "" {
		return errors.New("invalid --listen: address is empty or has outer whitespace")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid --listen %q: %w", addr, err)
	}
	if !netaddr.IsStrictLoopbackHost(host) {
		return fmt.Errorf("non-loopback --listen %q refused (loopback 127.0.0.1 / ::1 only)", addr)
	}
	if portStr == "" {
		return fmt.Errorf("forbidden --listen port %q (22 and 5555 refused)", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return fmt.Errorf("forbidden --listen port %q (22 and 5555 refused)", portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 || port == 22 || port == 5555 {
		return fmt.Errorf("forbidden --listen port %q (22 and 5555 refused)", portStr)
	}
	return nil
}

func defaultADBScopeForAction(action string) string {
	switch strings.TrimSpace(action) {
	case "install":
		return capability.ScopeADBInstall
	case "shell":
		return capability.ScopeADBShell
	case "dumpsys":
		return capability.ScopeADBDumpsys
	default:
		return capability.ScopeADBLogcat
	}
}

func runADBCMD(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "augsh adb <peer flags> - Native Auto-ADB over VPQN (Phase 5 PQ-mTLS)")
		fmt.Fprintln(stdout, "  - Zero USB cables, zero exposed Wi-Fi :5555")
		fmt.Fprintln(stdout, "  - Binds strictly on loopback 127.0.0.1:<ephemeral>")
		fmt.Fprintln(stdout, "  - Routine scopes: adb.logcat, adb.dumpsys")
		fmt.Fprintln(stdout, "  - Biometric-gated (<=60s APK/cmd SHA-256): adb.install, adb.shell")
		return 0
	}
	fs := flag.NewFlagSet("adb", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var pv peerFlagValues
	registerPeerFlags(fs, &pv)
	action := fs.String("action", "logcat", "ADB action (logcat, dumpsys, install, shell)")
	scope := fs.String("scope", "", "ADB capability scope (defaults from --action)")
	targetSHA := fs.String("target-sha256", "", "explicit 64-hex APK/cmd SHA-256 for biometric-gated adb.* scopes")
	apkPath := fs.String("apk", "", "compute SHA-256 directly from local APK file for adb.install")
	listenAddr := fs.String("listen", "127.0.0.1:0", "strict loopback proxy bind address (never non-loopback or :22/:5555)")
	maxConns := fs.Int("max-conns", 0, "stop cleanly after serving N bridged connections (0 = run until signal)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := validateLoopbackListen(*listenAddr); err != nil {
		fmt.Fprintf(stderr, "ADB_LISTEN_REFUSED: %v\n", err)
		return 1
	}
	if *maxConns < 0 {
		fmt.Fprintf(stderr, "REFUSED: --max-conns must be >= 0, got %d\n", *maxConns)
		return 2
	}
	effScope := *scope
	if effScope == "" {
		effScope = defaultADBScopeForAction(*action)
	}
	shaHex := strings.TrimSpace(*targetSHA)
	if *apkPath != "" {
		m, err := transfer.BuildManifest(*apkPath, transfer.DefaultChunkSize)
		if err != nil {
			fmt.Fprintf(stderr, "ADB_APK_HASH_ERROR: %v\n", err)
			return 1
		}
		shaHex = m.FileSHA256
	}

	ctx, cancel := context.WithTimeout(context.Background(), pv.timeout)
	defer cancel()
	rs, err := resolveRemoteSession(ctx, pv, []string{effScope})
	if err != nil {
		fmt.Fprintf(stderr, "ADB_CONN_ERROR: %v\n", err)
		return 1
	}
	tok, err := rs.resolveToken(ctx, effScope)
	if err != nil {
		fmt.Fprintf(stderr, "ADB_TOKEN_ERROR: %v\n", err)
		return 1
	}
	bio, err := rs.resolveBiometric(ctx, effScope, shaHex, "adb:"+*action)
	if err != nil {
		fmt.Fprintf(stderr, "ADB_BIO_ERROR: %v\n", err)
		return 1
	}

	// Open initial policy-checked PQ-mTLS stream cleanly to verify authorization before exposing listener,
	// OR verify tunnel on connect and serve connections cleanly.
	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		fmt.Fprintf(stderr, "ADB_LISTEN_ERROR: %v\n", err)
		return 1
	}
	defer ln.Close()

	// Pre-authorize first tunnel stream immediately so unauthorized requests fail closed right away!
	firstRemote, err := rs.client.DialADB(ctx, rs.addr, tok, bio, effScope, *action, shaHex)
	if err != nil {
		fmt.Fprintf(stderr, "ADB_TUNNEL_REFUSED: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "ADB_TUNNEL_READY listen=%s server=%s scope=%s\n", ln.Addr().String(), rs.serverNodeID, effScope)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	// A signal closes the listener AND cancels every bridge, so an idle bridged pair cannot hold shutdown forever.
	bctx, bcancel := context.WithCancel(context.Background())
	defer bcancel()
	runDone := make(chan struct{})
	defer close(runDone)
	go func() {
		select {
		case <-sigCh:
			_ = ln.Close()
			bcancel()
		case <-runDone:
		}
	}()

	served := 0
	var firstUsed bool
	var wg sync.WaitGroup
	for {
		localConn, err := ln.Accept()
		if err != nil {
			break
		}
		var remote net.Conn
		if !firstUsed {
			firstUsed = true
			remote = firstRemote
		} else {
			dCtx, dCancel := context.WithTimeout(context.Background(), pv.timeout)
			remote, err = rs.client.DialADB(dCtx, rs.addr, tok, bio, effScope, *action, shaHex)
			dCancel()
			if err != nil {
				_ = localConn.Close()
				continue
			}
		}
		served++
		wg.Add(1)
		go func(lc, rc net.Conn) {
			defer wg.Done()
			adb.BridgeContext(bctx, lc, rc, adb.DrainGrace)
		}(localConn, remote)
		if *maxConns > 0 && served >= *maxConns {
			_ = ln.Close()
			break
		}
	}
	if !firstUsed && firstRemote != nil {
		_ = firstRemote.Close()
	}
	wg.Wait()
	fmt.Fprintf(stdout, "ADB_TUNNEL_CLOSED conns=%d\n", served)
	return 0
}

func run(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(stdout)
		return 0
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "augsh %s (AGPL-3.0-or-later)\n", version)
		return 0
	case "info":
		fmt.Fprintf(stdout, "augsh %s\n", version)
		fmt.Fprintln(stdout, "license: GNU AGPL-3.0-or-later")
		fmt.Fprintln(stdout, "transport: TLS 1.3 + X25519MLKEM768 mandatory PQ mTLS")
		fmt.Fprintln(stdout, "auth: ephemeral X.509 certs (5-15m TTL) + Ed25519 capability tokens + augvaultd AF_UNIX/loopback broker")
		fmt.Fprintln(stdout, "step-up: <=60s hardware Ed25519 biometric assertion bound to exact SHA-256")
		fmt.Fprintln(stdout, "sandbox: os.Root path jail + readonly allowlist + scrubbed env + pgid timeout")
		fmt.Fprintln(stdout, "transfer: dual SHA-256 + BLAKE3-256 chunked delta-dedupe + parallel multiplexed resume")
		fmt.Fprintln(stdout, "auto-adb: loopback-only 127.0.0.1:<ephemeral> over VPQN (zero USB, zero :5555)")
		fmt.Fprintln(stdout, "break-glass: OpenSSH port 22 remains untouched as independent emergency fallback")
		return 0
	case "whoami":
		return runWhoAmICMD(args[1:], stdout, stderr)
	case "run", "exec":
		return runExecCMD(args[0], args[1:], stdout, stderr)
	case "transfer":
		return runTransferCMD(args[1:], stdout, stderr)
	case "adb":
		return runADBCMD(args[1:], stdout, stderr)
	case "hash-cmd":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "augsh hash-cmd: at least one command token required")
			return 2
		}
		norm, err := biometric.NormalizeCommand(args[1:])
		if err != nil {
			fmt.Fprintf(stderr, "augsh hash-cmd: %v\n", err)
			return 2
		}
		fmt.Fprintf(stdout, "%s\n", biometric.HashPayload([]byte(norm)))
		return 0
	case "hash-file":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "augsh hash-file: path required")
			return 2
		}
		m, err := transfer.BuildManifest(args[1], transfer.DefaultChunkSize)
		if err != nil {
			fmt.Fprintf(stderr, "augsh hash-file: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s  %s (%d bytes, %d chunks, blake3=%s)\n", m.FileSHA256, m.FileName, m.FileSize, len(m.Chunks), m.FileBLAKE3)
		return 0
	case "hash-blake3":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "augsh hash-blake3: path required")
			return 2
		}
		m, err := transfer.BuildManifest(args[1], transfer.DefaultChunkSize)
		if err != nil {
			fmt.Fprintf(stderr, "augsh hash-blake3: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s  %s (%d bytes, %d chunks, sha256=%s)\n", m.FileBLAKE3, m.FileName, m.FileSize, len(m.Chunks), m.FileSHA256)
		return 0
	case "transfer-plan":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "augsh transfer-plan: path required")
			return 2
		}
		m, err := transfer.BuildManifest(args[1], transfer.DefaultChunkSize)
		if err != nil {
			fmt.Fprintf(stderr, "augsh transfer-plan: %v\n", err)
			return 1
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(m); err != nil {
			fmt.Fprintf(stderr, "augsh transfer-plan: %v\n", err)
			return 1
		}
		return 0
	case "fleet-check":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "augsh fleet-check: fleet.json path required")
			return 2
		}
		reg, err := fleet.LoadManifestFile(args[1])
		if err != nil {
			fmt.Fprintf(stderr, "FLEET_CHECK_FAIL: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "FLEET_CHECK_OK peers=%d\n", len(reg.Peers()))
		return 0
	case "sandbox-check":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "augsh sandbox-check: command argv required")
			return 2
		}
		if err := sandbox.ValidateReadonlyArgv(args[1:]); err != nil {
			fmt.Fprintf(stderr, "SANDBOX_REFUSED: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "SANDBOX_ALLOW_READONLY %v\n", args[1:])
		return 0
	case "audit-verify":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "augsh audit-verify: audit.jsonl path required")
			return 2
		}
		n, last, err := audit.VerifyChain(args[1])
		if err != nil {
			fmt.Fprintf(stderr, "augsh audit-verify: FAIL: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "AUDIT_CHAIN_OK entries=%d head=%s\n", n, last)
		return 0
	case "cert-demo":
		nodeID := "node-demo-01"
		if len(args) >= 2 {
			nodeID = args[1]
		}
		ca, err := cert.NewCA("augshell-local-demo-ca", time.Now)
		if err != nil {
			fmt.Fprintf(stderr, "augsh cert-demo: %v\n", err)
			return 1
		}
		_, leaf, err := ca.Mint(nodeID, 10*time.Minute, []string{capability.ScopeExecReadonly})
		if err != nil {
			fmt.Fprintf(stderr, "augsh cert-demo: %v\n", err)
			return 1
		}
		kp, err := pq.GenerateHybridKeyPair()
		if err != nil {
			fmt.Fprintf(stderr, "augsh cert-demo: %v\n", err)
			return 1
		}
		pub, err := kp.PublicBundle(nodeID)
		if err != nil {
			fmt.Fprintf(stderr, "augsh cert-demo: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "CERT_DEMO_OK node=%s serial=%x ttl=10m mlkem768_ek=%dB x25519_pub=%dB\n",
			nodeID, leaf.SerialNumber, len(pub.MLKEMEncap), len(pub.X25519Pub))
		return 0
	default:
		fmt.Fprintf(stderr, "augsh: unknown subcommand %q (try --help)\n", args[0])
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
