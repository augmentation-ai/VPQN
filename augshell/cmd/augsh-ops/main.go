// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Command augsh-ops provides host deployment and operational primitives compiled
// directly against AugShell AugShell packages: VPQN bind validation,
// Ed25519 issuer key generation, ephemeral CA/vault broker daemon, scoped
// short-lived client cert/token minting, and WhoAmI + FSRead E2E smoke probes.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/netaddr"
	"github.com/augmentation-ai/augshell/pkg/proto"
	"github.com/augmentation-ai/augshell/pkg/vault"
)

var vpqnPrefix = netip.MustParsePrefix("100.64.0.0/10")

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

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	if path == "" || strings.TrimSpace(path) != path {
		return errors.New("refusing empty or whitespace-padded output path")
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return errors.New("refusing control character in output path")
		}
	}
	if mode&0o7000 != 0 || mode&^os.ModePerm != 0 {
		return fmt.Errorf("refusing special permission bits: %#o", mode)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink target %s", path)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular target %s", path)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
			return fmt.Errorf("refusing hardlinked target %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink parent directory %s", dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("parent path %s is not a directory", dir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, fmt.Sprintf(".%s.tmp.*", filepath.Base(path)))
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func checkVPQNBind(addr string, allowLoopback bool) error {
	if strings.TrimSpace(addr) != addr || addr == "" {
		return fmt.Errorf("listen address must not be empty or whitespace-padded: %q", addr)
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return fmt.Errorf("control character in listen address %q", addr)
		}
	}
	if err := proto.ValidateListenAddr(addr); err != nil {
		return err
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("non-ephemeral listen port 1..65535 required, got %q", portStr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("listen host must be a literal VPQN IP, got %q: %w", host, err)
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return fmt.Errorf("wildcard/unspecified/multicast listen IP %s is strictly forbidden", ip)
	}
	if allowLoopback && netaddr.IsStrictLoopbackHost(host) {
		return nil
	}
	if !vpqnPrefix.Contains(ip) {
		return fmt.Errorf("listen IP %s must lie inside VPQN 100.64.0.0/10 (pass --allow-loopback only for local self-test)", ip)
	}
	return nil
}

func parseIssuerPrivFile(path string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	raw, err := vault.ReadStrictSecretFile(path)
	if err != nil {
		return nil, nil, err
	}
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != ed25519.PrivateKeySize*2 {
		return nil, nil, fmt.Errorf("invalid 128-hex Ed25519 private key in %s", path)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, nil, fmt.Errorf("invalid 128-hex Ed25519 private key in %s", path)
		}
	}
	b, err := hex.DecodeString(trimmed)
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return nil, nil, fmt.Errorf("invalid 128-hex Ed25519 private key in %s", path)
	}
	priv := ed25519.PrivateKey(b)
	pub := priv.Public().(ed25519.PublicKey)
	return priv, pub, nil
}

type grantSpec struct {
	Name          string   `json:"name"`
	TokenFile     string   `json:"token_file"`
	CallerNodeID  string   `json:"caller_node_id"`
	MintNodeIDs   []string `json:"mint_node_ids,omitempty"`
	Principals    []string `json:"principals,omitempty"`
	TargetNodeIDs []string `json:"target_node_ids,omitempty"`
	Scopes        []string `json:"scopes"`
	MaxTTLSeconds int      `json:"max_ttl_seconds,omitempty"`
}

func cmdCheckBind(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	fs := flag.NewFlagSet("check-vpqn-bind", flag.ContinueOnError)
	fs.SetOutput(stderr)
	allowLoopback := fs.Bool("allow-loopback", false, "permit strict 127.0.0.1/::1 loopback for local offline tests")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: augsh-ops check-vpqn-bind [--allow-loopback] <ip:port>")
		return 2
	}
	if err := checkVPQNBind(fs.Arg(0), *allowLoopback); err != nil {
		fmt.Fprintf(stderr, "BIND_REFUSED: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "VPQN_BIND_OK %s\n", fs.Arg(0))
	return 0
}

func cmdInitIssuer(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	fs := flag.NewFlagSet("init-issuer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outKey := fs.String("out-key", "", "0600 Ed25519 issuer private key hex file")
	outPub := fs.String("out-pub", "", "0644 Ed25519 issuer public key 64-hex file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *outKey == "" || *outPub == "" {
		fmt.Fprintln(stderr, "REFUSED: --out-key and --out-pub are required")
		return 2
	}
	for _, p := range []string{*outKey, *outPub} {
		for i := 0; i < len(p); i++ {
			if p[i] < 0x20 || p[i] == 0x7f {
				fmt.Fprintln(stderr, "REFUSED: control character in output path")
				return 2
			}
		}
	}
	absKey, kerr := filepath.Abs(*outKey)
	absPub, perr := filepath.Abs(*outPub)
	if kerr != nil || perr != nil || absKey == absPub {
		fmt.Fprintln(stderr, "REFUSED: --out-key and --out-pub must be distinct valid paths")
		return 2
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintf(stderr, "KEYGEN_ERROR: %v\n", err)
		return 1
	}
	if err := writeAtomicFile(*outKey, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		fmt.Fprintf(stderr, "WRITE_KEY_ERROR: %v\n", err)
		return 1
	}
	if err := writeAtomicFile(*outPub, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		fmt.Fprintf(stderr, "WRITE_PUB_ERROR: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "ISSUER_INIT_OK pub=%s\n", hex.EncodeToString(pub))
	return 0
}

func maxTTLDurationFromSeconds(sec int) (time.Duration, error) {
	if sec < 0 || int64(sec) > int64(math.MaxInt64/int64(time.Second)) {
		return 0, fmt.Errorf("max_ttl_seconds out of range: %d", sec)
	}
	return time.Duration(sec) * time.Second, nil
}

func cmdServeVault(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	fs := flag.NewFlagSet("serve-vault", flag.ContinueOnError)
	fs.SetOutput(stderr)
	unixSock := fs.String("unix", "", "AF_UNIX socket path for local broker")
	listenAddr := fs.String("listen", "", "strict 127.0.0.1:port loopback broker address")
	caOut := fs.String("ca-out", "", "atomic 0644 output path for current ephemeral CA PEM")
	issuerKeyPath := fs.String("issuer-key", "", "0600 Ed25519 issuer private key hex path")
	grantsPath := fs.String("grants-file", "", "0600 JSON array of broker grant specs (pointing to 0600 token files)")
	caCN := fs.String("ca-cn", "augshell-vpqn-ca", "CA CommonName")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if (*unixSock == "" && *listenAddr == "") || (*unixSock != "" && *listenAddr != "") {
		fmt.Fprintln(stderr, "REFUSED: specify exactly one of --unix or --listen")
		return 2
	}
	if *caOut == "" || *issuerKeyPath == "" || *grantsPath == "" {
		fmt.Fprintln(stderr, "REFUSED: --ca-out, --issuer-key, and --grants-file are required")
		return 2
	}
	issuerPriv, issuerPub, err := parseIssuerPrivFile(*issuerKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "ISSUER_KEY_ERROR: %v\n", err)
		return 1
	}
	grantsRaw, err := vault.ReadStrictSecretBytes(*grantsPath)
	if err != nil {
		fmt.Fprintf(stderr, "GRANTS_READ_ERROR: %v\n", err)
		return 1
	}
	var specs []grantSpec
	if err := unmarshalStrictJSON(grantsRaw, &specs); err != nil {
		fmt.Fprintf(stderr, "GRANTS_JSON_ERROR: %v\n", err)
		return 1
	}
	grants := make([]vault.Grant, 0, len(specs))
	for _, sp := range specs {
		tok, err := vault.ReadStrictSecretFile(sp.TokenFile)
		if err != nil {
			fmt.Fprintf(stderr, "GRANT_TOKEN_ERROR (%s): %v\n", sp.Name, err)
			return 1
		}
		tok = strings.TrimSpace(tok)
		maxTTL, err := maxTTLDurationFromSeconds(sp.MaxTTLSeconds)
		if err != nil {
			fmt.Fprintf(stderr, "GRANT_TTL_ERROR (%s): %v\n", sp.Name, err)
			return 1
		}
		grants = append(grants, vault.Grant{
			Name:          sp.Name,
			Token:         tok,
			CallerNodeID:  sp.CallerNodeID,
			MintNodeIDs:   sp.MintNodeIDs,
			Principals:    sp.Principals,
			TargetNodeIDs: sp.TargetNodeIDs,
			Scopes:        sp.Scopes,
			MaxTTL:        maxTTL,
		})
	}
	ca, err := cert.NewCA(*caCN, time.Now)
	if err != nil {
		fmt.Fprintf(stderr, "CA_ERROR: %v\n", err)
		return 1
	}
	if err := writeAtomicFile(*caOut, ca.ExportCertPEM(), 0o644); err != nil {
		fmt.Fprintf(stderr, "CA_OUT_ERROR: %v\n", err)
		return 1
	}
	cfg := vault.ServerConfig{
		Grants:     grants,
		CA:         ca,
		IssuerPriv: issuerPriv,
		IssuerPub:  issuerPub,
	}
	var srv *vault.Server
	if *unixSock != "" {
		if err := os.MkdirAll(filepath.Dir(*unixSock), 0o750); err != nil {
			fmt.Fprintf(stderr, "SOCKET_DIR_ERROR: %v\n", err)
			return 1
		}
		srv, err = vault.StartUnix(*unixSock, cfg)
	} else {
		srv, err = vault.StartLoopback(*listenAddr, cfg)
	}
	if err != nil {
		fmt.Fprintf(stderr, "VAULT_START_ERROR: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "AUGSHELL_VAULT_READY addr=%s ca_out=%s\n", srv.Addr(), *caOut)
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	_ = srv.Close()
	fmt.Fprintln(stdout, "AUGSHELL_VAULT_STOPPED")
	return 0
}

func cmdSmoke(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	fs := flag.NewFlagSet("smoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "", "target augshelld host:port")
	serverID := fs.String("server-id", "", "expected server SPIFFE node ID")
	nodeID := fs.String("node-id", "augsh-client", "caller SPIFFE node ID")
	principal := fs.String("principal", "operator", "capability principal")
	vaultUnix := fs.String("vault-unix", "", "augvaultd AF_UNIX socket")
	vaultURL := fs.String("vault-url", "", "augvaultd loopback URL")
	vaultTokenFile := fs.String("vault-token-file", "", "0600/0400 vault bearer token file")
	caCertPath := fs.String("ca-cert", "", "pinned CA certificate PEM")
	issuerPubSpec := fs.String("issuer-pub", "", "64-hex Ed25519 issuer public key or file")
	readRel := fs.String("read-rel", "probe.txt", "relative file inside daemon sandbox to verify via MethodFSRead")
	wantSHA := fs.String("want-sha256", "", "optional expected 64-hex SHA-256 of fs_read payload")
	timeout := fs.Duration("timeout", 15*time.Second, "RPC timeout")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *addr == "" || *serverID == "" || *caCertPath == "" || *issuerPubSpec == "" || (*vaultUnix == "" && *vaultURL == "") {
		fmt.Fprintln(stderr, "REFUSED: --addr, --server-id, --ca-cert, --issuer-pub, and --vault-unix/--vault-url are required")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	vc, err := vault.ResolveClient(*vaultUnix, *vaultURL, *vaultTokenFile)
	if err != nil {
		fmt.Fprintf(stderr, "VAULT_CLIENT_ERROR: %v\n", err)
		return 1
	}
	caPEM, err := vault.ReadTrustFile(*caCertPath)
	if err != nil {
		fmt.Fprintf(stderr, "CA_READ_ERROR: %v\n", err)
		return 1
	}
	ipBytes, err := vault.ParseEd25519PubSpec(*issuerPubSpec)
	if err != nil {
		fmt.Fprintf(stderr, "ISSUER_PUB_ERROR: %v\n", err)
		return 1
	}
	issuerPub := ed25519.PublicKey(ipBytes)
	if _, err := vc.FetchVerifiedCAInfo(ctx, vault.TrustPins{CACertPEM: caPEM, IssuerPub: issuerPub}); err != nil {
		fmt.Fprintf(stderr, "VAULT_TRUST_ERROR: %v\n", err)
		return 1
	}
	ca, err := cert.LoadVerifyCA(caPEM, time.Now)
	if err != nil {
		fmt.Fprintf(stderr, "CA_LOAD_ERROR: %v\n", err)
		return 1
	}
	prov, err := vault.NewAutoRotator(ctx, vc, ca, *nodeID, 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly, capability.ScopeFSRead})
	if err != nil {
		fmt.Fprintf(stderr, "CERT_ROTATOR_ERROR: %v\n", err)
		return 1
	}

	cli := &proto.Client{
		CA:               ca,
		CertProvider:     prov,
		ExpectedServerID: *serverID,
	}

	whoResp, err := cli.WhoAmI(ctx, *addr)
	if err != nil || !whoResp.OK {
		fmt.Fprintf(stderr, "SMOKE_WHOAMI_FAIL: err=%v resp=%s\n", err, whoResp.Error)
		return 1
	}
	if whoResp.PQCurve != "X25519MLKEM768" {
		fmt.Fprintf(stderr, "SMOKE_PQ_FAIL: expected X25519MLKEM768, got %q\n", whoResp.PQCurve)
		return 1
	}
	fmt.Fprintf(stdout, "SMOKE_WHOAMI_OK server=%s caller=%s curve=%s\n", whoResp.ServerNodeID, whoResp.PeerNodeID, whoResp.PQCurve)

	tok, err := vc.IssueToken(ctx, vault.IssueTokenRequest{
		Principal:    *principal,
		NodeID:       *nodeID,
		TargetNodeID: *serverID,
		Scopes:       []string{capability.ScopeFSRead},
		TTLSeconds:   int(capability.MaxTokenTTL.Seconds()),
	})
	if err != nil {
		fmt.Fprintf(stderr, "TOKEN_ISSUE_ERROR: %v\n", err)
		return 1
	}
	if err := tok.Verify(issuerPub, time.Now(), *nodeID, *serverID, capability.ScopeFSRead); err != nil {
		fmt.Fprintf(stderr, "TOKEN_VERIFY_ERROR: %v\n", err)
		return 1
	}
	fsResp, err := cli.FSRead(ctx, *addr, tok, *readRel, 65536)
	if err != nil || !fsResp.OK {
		fmt.Fprintf(stderr, "SMOKE_FS_READ_FAIL: err=%v resp=%s\n", err, fsResp.Error)
		return 1
	}
	sum := sha256.Sum256(fsResp.FileData)
	gotSHA := hex.EncodeToString(sum[:])
	if *wantSHA != "" && !strings.EqualFold(gotSHA, strings.TrimSpace(*wantSHA)) {
		fmt.Fprintf(stderr, "SMOKE_FS_READ_HASH_MISMATCH: got=%s want=%s\n", gotSHA, *wantSHA)
		return 1
	}
	fmt.Fprintf(stdout, "SMOKE_FS_READ_OK rel=%s bytes=%d sha256=%s audit_seq=%d\n", *readRel, len(fsResp.FileData), gotSHA, fsResp.AuditSeq)
	return 0
}

func cmdMintClient(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	fs := flag.NewFlagSet("mint-client-bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	vaultUnix := fs.String("vault-unix", "", "augvaultd AF_UNIX socket")
	vaultURL := fs.String("vault-url", "", "augvaultd loopback URL")
	vaultTokenFile := fs.String("vault-token-file", "", "0600/0400 vault bearer token file")
	caCertPath := fs.String("ca-cert", "", "pinned CA certificate PEM")
	issuerPubSpec := fs.String("issuer-pub", "", "64-hex Ed25519 issuer public key or file")
	nodeID := fs.String("node-id", "augsh-client", "caller SPIFFE node ID")
	serverID := fs.String("server-id", "", "target server SPIFFE node ID")
	principal := fs.String("principal", "operator", "capability principal")
	scopesCSV := fs.String("scopes", "exec.readonly,fs.read", "comma-separated capability scopes")
	ttl := fs.Duration("ttl", 15*time.Minute, "ephemeral cert & token TTL (5m..15m)")
	outDir := fs.String("out-dir", "", "output directory for ca.pem, client.pem, client.key (0600), token.json (0600)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if (*vaultUnix == "" && *vaultURL == "") || *caCertPath == "" || *issuerPubSpec == "" || *serverID == "" || *outDir == "" {
		fmt.Fprintln(stderr, "REFUSED: --vault-unix/--vault-url, --ca-cert, --issuer-pub, --server-id, and --out-dir required")
		return 2
	}
	if *ttl <= 0 || *ttl > capability.MaxTokenTTL {
		fmt.Fprintf(stderr, "REFUSED: --ttl must be in (0, %s], got %s\n", capability.MaxTokenTTL, *ttl)
		return 2
	}
	var scopes []string
	for _, s := range strings.Split(*scopesCSV, ",") {
		s = strings.TrimSpace(s)
		if s != "" {
			scopes = append(scopes, s)
		}
	}
	if len(scopes) == 0 {
		fmt.Fprintln(stderr, "REFUSED: --scopes must contain at least one scope")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	vc, err := vault.ResolveClient(*vaultUnix, *vaultURL, *vaultTokenFile)
	if err != nil {
		fmt.Fprintf(stderr, "VAULT_CLIENT_ERROR: %v\n", err)
		return 1
	}
	caPEM, err := vault.ReadTrustFile(*caCertPath)
	if err != nil {
		fmt.Fprintf(stderr, "CA_READ_ERROR: %v\n", err)
		return 1
	}
	ipBytes, err := vault.ParseEd25519PubSpec(*issuerPubSpec)
	if err != nil {
		fmt.Fprintf(stderr, "ISSUER_PUB_ERROR: %v\n", err)
		return 1
	}
	issuerPub := ed25519.PublicKey(ipBytes)
	if _, err := vc.FetchVerifiedCAInfo(ctx, vault.TrustPins{CACertPEM: caPEM, IssuerPub: issuerPub}); err != nil {
		fmt.Fprintf(stderr, "VAULT_TRUST_ERROR: %v\n", err)
		return 1
	}
	pair, leaf, err := vc.MintTLSCert(ctx, *nodeID, *ttl, scopes)
	if err != nil {
		fmt.Fprintf(stderr, "MINT_CERT_ERROR: %v\n", err)
		return 1
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		fmt.Fprintf(stderr, "MARSHAL_KEY_ERROR: %v\n", err)
		return 1
	}
	tok, err := vc.IssueToken(ctx, vault.IssueTokenRequest{
		Principal:    *principal,
		NodeID:       *nodeID,
		TargetNodeID: *serverID,
		Scopes:       scopes,
		TTLSeconds:   int(ttl.Seconds()),
	})
	if err != nil {
		fmt.Fprintf(stderr, "ISSUE_TOKEN_ERROR: %v\n", err)
		return 1
	}
	tokJSON, err := json.Marshal(tok)
	if err != nil {
		fmt.Fprintf(stderr, "TOKEN_JSON_ERROR: %v\n", err)
		return 1
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		fmt.Fprintf(stderr, "MKDIR_ERROR: %v\n", err)
		return 1
	}
	if err := writeAtomicFile(filepath.Join(*outDir, "ca.pem"), caPEM, 0o644); err != nil {
		fmt.Fprintf(stderr, "WRITE_CA_ERROR: %v\n", err)
		return 1
	}
	if err := writeAtomicFile(filepath.Join(*outDir, "client.pem"), certPEM, 0o644); err != nil {
		fmt.Fprintf(stderr, "WRITE_CERT_ERROR: %v\n", err)
		return 1
	}
	if err := writeAtomicFile(filepath.Join(*outDir, "client.key"), keyPEM, 0o600); err != nil {
		fmt.Fprintf(stderr, "WRITE_KEY_ERROR: %v\n", err)
		return 1
	}
	if err := writeAtomicFile(filepath.Join(*outDir, "token.json"), append(tokJSON, '\n'), 0o600); err != nil {
		fmt.Fprintf(stderr, "WRITE_TOKEN_ERROR: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "CLIENT_BUNDLE_OK dir=%s node=%s target=%s ttl=%s\n", *outDir, *nodeID, *serverID, ttl.String())
	return 0
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: augsh-ops <check-vpqn-bind|init-issuer|serve-vault|mint-client-bundle|smoke> [flags]")
		os.Exit(2)
	}
	var rc int
	switch os.Args[1] {
	case "check-vpqn-bind":
		rc = cmdCheckBind(os.Args[2:], os.Stdout, os.Stderr)
	case "init-issuer":
		rc = cmdInitIssuer(os.Args[2:], os.Stdout, os.Stderr)
	case "serve-vault":
		rc = cmdServeVault(os.Args[2:], os.Stdout, os.Stderr)
	case "mint-client-bundle":
		rc = cmdMintClient(os.Args[2:], os.Stdout, os.Stderr)
	case "smoke":
		rc = cmdSmoke(os.Args[2:], os.Stdout, os.Stderr)
	default:
		fmt.Fprintf(os.Stderr, "augsh-ops: unknown subcommand %q\n", os.Args[1])
		rc = 2
	}
	os.Exit(rc)
}
