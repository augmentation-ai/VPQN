// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Command augshelld is the AugShell Phase 4 PQ-mTLS peer daemon.
// It strictly refuses port 22 (leaving OpenSSH intact as break-glass fallback)
// and port 5555 (Wi-Fi ADB).
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/augmentation-ai/augshell/pkg/audit"
	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/fleet"
	"github.com/augmentation-ai/augshell/pkg/netaddr"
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
	fmt.Fprintln(w, "augshelld - AugShell Phase 5 PQ-mTLS Daemon (AGPL-3.0-or-later)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  augshelld version")
	fmt.Fprintln(w, "  augshelld info")
	fmt.Fprintln(w, "  augshelld check-listen <host:port>")
	fmt.Fprintln(w, "  augshelld check-sandbox <dir>")
	fmt.Fprintln(w, "  augshelld serve --listen <host:port> --node-id <id> --sandbox-root <dir> [--vault-unix <sock>|--vault-url <url>] [--vault-token-file <0600-path>] [--ca-cert <ca.pem>] [--cert <leaf.pem> --key <leaf.key> --issuer-pub <hex-or-file>] [--bio-pub <hex-or-file>] [--adb-target <127.0.0.1:port> [--adb-lab-opaque-stream]] [--transfer-root <dir>] [--audit-log <path>] [--fleet-policy <fleet.json>] [--require-dual-blake3] [--self-test-ca]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Break-glass coexistence: OpenSSH on port 22 is NEVER modified or bound.")
}

func parseEd25519PubHex(spec string) (ed25519.PublicKey, error) {
	b, err := vault.ParseEd25519PubSpec(spec)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(b), nil
}

func validateLoopbackADBTarget(addr string) error {
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return fmt.Errorf("control character in --adb-target %q", addr)
		}
	}
	if strings.TrimSpace(addr) != addr || addr == "" {
		return fmt.Errorf("invalid --adb-target %q", addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid --adb-target %q: %w", addr, err)
	}
	if !netaddr.IsStrictLoopbackHost(host) {
		return fmt.Errorf("non-loopback --adb-target %q refused (127.0.0.1 or ::1 only)", addr)
	}
	if portStr == "" {
		return fmt.Errorf("forbidden --adb-target port %q (22 and 5555 refused)", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return fmt.Errorf("forbidden --adb-target port %q (22 and 5555 refused)", portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 || port == 22 || port == 5555 {
		return fmt.Errorf("forbidden --adb-target port %q (22 and 5555 refused)", portStr)
	}
	return nil
}

func validateServePathFlag(name, val string) error {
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

func runServe(args []string, stdout, stderr io.Writer, stopCh <-chan os.Signal) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8443", "PQ-mTLS listen address (never port 22 or 5555)")
	nodeID := fs.String("node-id", "", "node identity SAN (spiffe://vpqn.local/node/<id>)")
	sandboxRoot := fs.String("sandbox-root", "", "os.Root confined directory for fs.read & exec")
	transferRoot := fs.String("transfer-root", "", "destination directory for verified transfers")
	auditLog := fs.String("audit-log", "", "append-only chained SHA-256 JSONL audit log")
	fleetPolicyPath := fs.String("fleet-policy", "", "optional fleet manifest JSON enforcing fail-closed peer lookup and allowed_scopes ceiling")
	requireDual := fs.Bool("require-dual-blake3", true, "enforce strict dual SHA-256 + BLAKE3-256 transfer verification")
	vaultUnix := fs.String("vault-unix", "", "AF_UNIX socket path to augvaultd coordinator broker")
	vaultURL := fs.String("vault-url", "", "plain http://127.0.0.1 or http://[::1] URL to the augvaultd coordinator broker (https is refused)")
	vaultTokenFile := fs.String("vault-token-file", "", "0600/0400 file containing augvaultd bearer token")
	caCertPath := fs.String("ca-cert", "", "pinned coordinator CA certificate PEM file")
	certPath := fs.String("cert", "", "static node leaf certificate PEM (requires --ca-cert and --key)")
	keyPath := fs.String("key", "", "0600/0400 static node leaf private key PEM")
	issuerPubSpec := fs.String("issuer-pub", "", "64-hex Ed25519 capability issuer public key (or file path)")
	bioPubSpec := fs.String("bio-pub", "", "64-hex Ed25519 hardware biometric public key (or file path)")
	bioKeyID := fs.String("bio-key-id", "", "trusted biometric key identifier")
	adbOpaque := fs.Bool("adb-lab-opaque-stream", false, "LAB ONLY: let adb_connect bridge raw adb protocol bytes to --adb-target; the approved action, target and payload digest are NOT enforced on those bytes (default: adb_connect is refused)")
	adbTarget := fs.String("adb-target", "", "loopback Auto-ADB bridge target (127.0.0.1:<port>, never :22/:5555)")
	selfTestCA := fs.Bool("self-test-ca", false, "run with an ephemeral in-memory lab CA (for offline self-test)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	for _, pf := range []struct{ name, val string }{
		{"--sandbox-root", *sandboxRoot},
		{"--transfer-root", *transferRoot},
		{"--audit-log", *auditLog},
		{"--fleet-policy", *fleetPolicyPath},
		{"--vault-unix", *vaultUnix},
		{"--vault-url", *vaultURL},
		{"--vault-token-file", *vaultTokenFile},
		{"--ca-cert", *caCertPath},
		{"--cert", *certPath},
		{"--key", *keyPath},
	} {
		if pf.val != "" {
			if err := validateServePathFlag(pf.name, pf.val); err != nil {
				fmt.Fprintf(stderr, "REFUSED: %v\n", err)
				return 2
			}
		}
	}
	if len(*bioKeyID) > 128 {
		fmt.Fprintln(stderr, "REFUSED: --bio-key-id exceeds 128 byte limit")
		return 2
	}
	if err := proto.ValidateListenAddr(*listen); err != nil {
		fmt.Fprintf(stderr, "REFUSED: %v\n", err)
		return 1
	}
	if err := cert.ValidateNodeID(*nodeID); err != nil {
		fmt.Fprintf(stderr, "REFUSED: %v\n", err)
		return 2
	}
	if *adbOpaque && *adbTarget == "" {
		fmt.Fprintln(stderr, "REFUSED: --adb-lab-opaque-stream needs --adb-target")
		return 2
	}
	if *adbTarget != "" {
		if err := validateLoopbackADBTarget(*adbTarget); err != nil {
			fmt.Fprintf(stderr, "ADB_TARGET_REFUSED: %v\n", err)
			return 1
		}
	}
	if *bioKeyID != "" {
		if strings.TrimSpace(*bioKeyID) == "" || strings.ContainsAny(*bioKeyID, "\x00\r\n\t ") {
			fmt.Fprintln(stderr, "REFUSED: --bio-key-id must not be blank or contain whitespace/control characters")
			return 2
		}
		for i := 0; i < len(*bioKeyID); i++ {
			if (*bioKeyID)[i] < 0x20 || (*bioKeyID)[i] == 0x7f {
				fmt.Fprintln(stderr, "REFUSED: --bio-key-id must not be blank or contain whitespace/control characters")
				return 2
			}
		}
	}
	if *transferRoot != "" {
		if _, err := sandbox.ValidateRootDir(*transferRoot); err != nil {
			fmt.Fprintf(stderr, "TRANSFER_ROOT_REFUSED: %v\n", err)
			return 1
		}
	}
	cfs, err := sandbox.OpenConfinedFS(*sandboxRoot)
	if err != nil {
		fmt.Fprintf(stderr, "SANDBOX_REFUSED: %v\n", err)
		return 1
	}
	defer cfs.Close()

	var fleetReg *fleet.Registry
	if *fleetPolicyPath != "" {
		fleetReg, err = fleet.LoadManifestFile(*fleetPolicyPath)
		if err != nil {
			fmt.Fprintf(stderr, "FLEET_POLICY_REFUSED: %v\n", err)
			return 1
		}
	}

	var (
		ca           *cert.CA
		certProv     cert.CertProvider
		issuerPub    ed25519.PublicKey
		bioVerifier  *biometric.Verifier
		authModeName string
	)

	useVault := *vaultUnix != "" || *vaultURL != ""
	useStaticFiles := !useVault && (*caCertPath != "" || *certPath != "" || *keyPath != "")

	switch {
	case *selfTestCA && (useVault || useStaticFiles):
		fmt.Fprintln(stderr, "REFUSED: --self-test-ca cannot be combined with vault or static CA/cert flags")
		return 2
	case useVault:
		vc, err := vault.ResolveClient(*vaultUnix, *vaultURL, *vaultTokenFile)
		if err != nil {
			fmt.Fprintf(stderr, "VAULT_REFUSED: %v\n", err)
			return 1
		}
		// Trust is pinned out of band: the vault is only a source of certificates, never of trust anchors.
		if *caCertPath == "" || *issuerPubSpec == "" {
			fmt.Fprintln(stderr, "REFUSED: vault mode requires independent trust pins --ca-cert and --issuer-pub (they are never taken from the vault)")
			return 2
		}
		caPEM, err := vault.ReadTrustFile(*caCertPath)
		if err != nil {
			fmt.Fprintf(stderr, "CA_READ_ERROR: %v\n", err)
			return 1
		}
		issuerPub, err = parseEd25519PubHex(*issuerPubSpec)
		if err != nil {
			fmt.Fprintf(stderr, "ISSUER_PUB_ERROR: %v\n", err)
			return 1
		}
		pins := vault.TrustPins{CACertPEM: caPEM, IssuerPub: issuerPub}
		bioKID := *bioKeyID
		if bioKID == "" {
			bioKID = "augshell-bio"
		}
		var bioPub ed25519.PublicKey
		if *bioPubSpec != "" {
			bioPub, err = parseEd25519PubHex(*bioPubSpec)
			if err != nil {
				fmt.Fprintf(stderr, "BIO_PUB_ERROR: %v\n", err)
				return 1
			}
			pins.BioPub, pins.BioKeyID = bioPub, bioKID
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err = vc.FetchVerifiedCAInfo(ctx, pins)
		cancel()
		if err != nil {
			fmt.Fprintf(stderr, "VAULT_TRUST_ERROR: %v\n", err)
			return 1
		}
		ca, err = cert.LoadVerifyCA(caPEM, time.Now)
		if err != nil {
			fmt.Fprintf(stderr, "CA_LOAD_ERROR: %v\n", err)
			return 1
		}
		rotCtx, rotCancel := context.WithTimeout(context.Background(), 10*time.Second)
		vrot, err := vault.NewAutoRotator(rotCtx, vc, ca, *nodeID, 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
		rotCancel()
		if err != nil {
			fmt.Fprintf(stderr, "VAULT_ROTATOR_ERROR: %v\n", err)
			return 1
		}
		certProv = vrot
		if bioPub != nil {
			bioVerifier = biometric.NewVerifier(map[string]ed25519.PublicKey{bioKID: bioPub}, time.Now)
		}
		authModeName = "augvaultd"
	case useStaticFiles:
		if *caCertPath == "" || *certPath == "" || *keyPath == "" || *issuerPubSpec == "" {
			fmt.Fprintln(stderr, "REFUSED: static CA mode requires --ca-cert, --cert, --key, and --issuer-pub")
			return 2
		}
		caPEM, err := vault.ReadTrustFile(*caCertPath)
		if err != nil {
			fmt.Fprintf(stderr, "CA_READ_ERROR: %v\n", err)
			return 1
		}
		ca, err = cert.LoadVerifyCA(caPEM, time.Now)
		if err != nil {
			fmt.Fprintf(stderr, "CA_LOAD_ERROR: %v\n", err)
			return 1
		}
		keyPEMStr, err := vault.ReadStrictSecretBytes(*keyPath)
		if err != nil {
			fmt.Fprintf(stderr, "KEY_PERM_REFUSED: --key refused: %v\n", err)
			return 1
		}
		certPEM, err := vault.ReadTrustFile(*certPath)
		if err != nil {
			fmt.Fprintf(stderr, "CERT_READ_ERROR: %v\n", err)
			return 1
		}
		certProv, err = cert.NewStaticCertProvider(certPEM, keyPEMStr, ca, *nodeID)
		if err != nil {
			fmt.Fprintf(stderr, "CERT_VERIFY_ERROR: %v\n", err)
			return 1
		}
		issuerPub, err = parseEd25519PubHex(*issuerPubSpec)
		if err != nil {
			fmt.Fprintf(stderr, "ISSUER_PUB_ERROR: %v\n", err)
			return 1
		}
		if *bioPubSpec != "" {
			bp, err := parseEd25519PubHex(*bioPubSpec)
			if err != nil {
				fmt.Fprintf(stderr, "BIO_PUB_ERROR: %v\n", err)
				return 1
			}
			kid := *bioKeyID
			if kid == "" {
				kid = "augshell-bio"
			}
			bioVerifier = biometric.NewVerifier(map[string]ed25519.PublicKey{kid: bp}, time.Now)
		}
		authModeName = "ca-file"
	case *selfTestCA:
		ca, err = cert.NewCA("augshelld-lab-ca", time.Now)
		if err != nil {
			fmt.Fprintf(stderr, "CA_ERROR: %v\n", err)
			return 1
		}
		rot, err := cert.NewAutoRotator(ca, *nodeID, 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
		if err != nil {
			fmt.Fprintf(stderr, "ROTATOR_ERROR: %v\n", err)
			return 1
		}
		certProv = rot
		issuerPub, _, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintf(stderr, "KEY_ERROR: %v\n", err)
			return 1
		}
		authModeName = "self-test-ca"
	default:
		fmt.Fprintln(stderr, "REFUSED: specify --vault-unix/--vault-url + --vault-token-file, or --ca-cert/--cert/--key/--issuer-pub, or --self-test-ca")
		return 2
	}

	tRoot := *transferRoot
	if tRoot == "" {
		tRoot = filepath.Join(cfs.RootDir(), "incoming")
	}
	chunkDir := filepath.Join(tRoot, ".chunks")
	store, err := transfer.OpenChunkStore(chunkDir)
	if err != nil {
		fmt.Fprintf(stderr, "CHUNK_STORE_ERROR: %v\n", err)
		return 1
	}

	var aud *audit.Logger
	if *auditLog != "" {
		aud, err = audit.Open(*auditLog, time.Now)
		if err != nil {
			fmt.Fprintf(stderr, "AUDIT_LOG_ERROR: %v\n", err)
			return 1
		}
	}

	var adbDial func(context.Context) (net.Conn, error)
	if *adbTarget != "" {
		target := *adbTarget
		adbDial = func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			d.Timeout = 5 * time.Second
			return d.DialContext(ctx, "tcp", target)
		}
	}

	srv, err := proto.StartServer(*listen, proto.ServerConfig{
		NodeID:            *nodeID,
		CA:                ca,
		CertProvider:      certProv,
		IssuerPub:         issuerPub,
		BioVerifier:       bioVerifier,
		Audit:             aud,
		ChunkStore:        store,
		TransferRoot:      tRoot,
		RequireDualBLAKE3: *requireDual,
		FleetPolicy:       fleetReg,
		SandboxFS:         cfs,
		ADBDialLocal:      adbDial,
		ADBOpaqueStream:   *adbOpaque,
		ExecSandbox: &sandbox.ExecSandbox{
			WorkDir:        cfs.RootDir(),
			Timeout:        sandbox.DefaultExecTimeout,
			MaxOutputBytes: sandbox.DefaultMaxOutputBytes,
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "LISTEN_ERROR: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "AUGSHELLD_READY addr=%s node=%s auth=%s dual_blake3=%v fleet_policy=%v\n", srv.Addr(), *nodeID, authModeName, *requireDual, fleetReg != nil)

	if stopCh == nil {
		sig := make(chan os.Signal, 2)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
	} else {
		<-stopCh
	}
	_ = srv.Close()
	fmt.Fprintln(stdout, "AUGSHELLD_STOPPED")
	return 0
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithStop(args, stdout, stderr, nil)
}

func runWithStop(args []string, stdout, stderr io.Writer, stopCh <-chan os.Signal) int {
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
		fmt.Fprintf(stdout, "augshelld %s (AGPL-3.0-or-later)\n", version)
		return 0
	case "info":
		fmt.Fprintf(stdout, "augshelld %s\n", version)
		fmt.Fprintln(stdout, "policy: zero port 22, zero Wi-Fi ADB :5555, zero static authorized_keys")
		fmt.Fprintln(stdout, "crypto: mandatory TLS 1.3 X25519MLKEM768 mTLS + 5-15m ephemeral certs + augvaultd broker")
		fmt.Fprintln(stdout, "sandbox: os.Root path confinement + hardlink refusal + exec.readonly allowlist + scrubbed env + pgid kill")
		fmt.Fprintln(stdout, "transfer: strict dual SHA-256 + BLAKE3-256 chunked delta-dedupe + parallel multiplexed resume")
		fmt.Fprintln(stdout, "audit: append-only chained SHA-256 JSONL receipts (0600, symlink-refusing)")
		fmt.Fprintln(stdout, "break-glass: OpenSSH remains untouched for out-of-band recovery")
		return 0
	case "check-listen":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "augshelld check-listen: <host:port> required")
			return 2
		}
		if err := proto.ValidateListenAddr(args[1]); err != nil {
			fmt.Fprintf(stderr, "REFUSED: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "LISTEN_ADDR_OK %s\n", args[1])
		return 0
	case "check-sandbox":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "augshelld check-sandbox: <dir> required")
			return 2
		}
		abs, err := sandbox.ValidateRootDir(args[1])
		if err != nil {
			fmt.Fprintf(stderr, "SANDBOX_ROOT_REFUSED: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "SANDBOX_ROOT_OK %s\n", abs)
		return 0
	case "serve":
		return runServe(args[1:], stdout, stderr, stopCh)
	default:
		fmt.Fprintf(stderr, "augshelld: unknown subcommand %q (try --help)\n", args[0])
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
