// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/proto"
	"github.com/augmentation-ai/augshell/pkg/sandbox"
	"github.com/augmentation-ai/augshell/pkg/transfer"
	"github.com/augmentation-ai/augshell/pkg/vault"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type liveEnv struct {
	vaultURL  string
	tokenFile string
	caFile    string
	issuerHex string
	bioHex    string
	mintCA    *cert.CA
	addr      string
	serverID  string
	xferRoot  string
	adbEcho   net.Listener
	stop      func()
}

func writeSecret(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func startLiveEnv(t *testing.T) *liveEnv {
	t.Helper()
	dir := t.TempDir()
	ca, err := cert.NewCA("augsh-live-test-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bioPub, bioPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const bearer = "live-test-vault-bearer-0123456789"
	const srvBearer = "live-test-server-bearer-0123456789"
	const serverID = "node-live-srv"
	vsrv, err := vault.StartLoopback("127.0.0.1:0", vault.ServerConfig{
		Grants: []vault.Grant{
			{
				Name: "augsh-client", Token: bearer, CallerNodeID: "augsh-client",
				Principals: []string{"operator"}, TargetNodeIDs: []string{serverID},
				Scopes: []string{capability.ScopeExecReadonly, capability.ScopeFSRead, capability.ScopeFSPut,
					capability.ScopeADBLogcat, capability.ScopeADBInstall, capability.ScopeADBShell, capability.ScopeADBDumpsys},
			},
			{Name: "live-srv", Token: srvBearer, CallerNodeID: serverID, Scopes: []string{capability.ScopeExecReadonly}},
		},
		CA:         ca,
		IssuerPriv: issuerPriv,
		BioKeyID:   "hw-key-live",
		BioPriv:    bioPriv,
		Approver: func(_ context.Context, req vault.BiometricApproveRequest) (bool, error) {
			return true, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	vaultURL := "http://" + vsrv.Addr()
	tokenFile := writeSecret(t, dir, "vault.token", bearer, 0o600)

	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, ca.ExportCertPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	srvTokenFile := writeSecret(t, dir, "srv.token", srvBearer, 0o600)
	vc, err := vault.ResolveClient("", vaultURL, srvTokenFile)
	if err != nil {
		t.Fatal(err)
	}
	verifyCA, err := cert.LoadVerifyCA(ca.ExportCertPEM(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rot, err := vault.NewAutoRotator(context.Background(), vc, verifyCA, serverID, 10*time.Minute, 2*time.Minute, []string{capability.ScopeExecReadonly})
	if err != nil {
		t.Fatal(err)
	}

	sbRoot := filepath.Join(dir, "sandbox")
	if err := os.MkdirAll(sbRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	cfs, err := sandbox.OpenConfinedFS(sbRoot)
	if err != nil {
		t.Fatal(err)
	}
	xferRoot := filepath.Join(dir, "incoming")
	store, err := transfer.OpenChunkStore(filepath.Join(xferRoot, ".chunks"))
	if err != nil {
		t.Fatal(err)
	}
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	srv, err := proto.StartServer("127.0.0.1:0", proto.ServerConfig{
		NodeID:            serverID,
		CA:                verifyCA,
		CertProvider:      rot,
		IssuerPub:         issuerPub,
		BioVerifier:       biometric.NewVerifier(map[string]ed25519.PublicKey{"hw-key-live": bioPub}, nil),
		ChunkStore:        store,
		TransferRoot:      xferRoot,
		RequireDualBLAKE3: true,
		SandboxFS:         cfs,
		ExecSandbox: &sandbox.ExecSandbox{
			WorkDir:        cfs.RootDir(),
			Timeout:        sandbox.DefaultExecTimeout,
			MaxOutputBytes: sandbox.DefaultMaxOutputBytes,
		},
		ADBOpaqueStream: true,
		ADBDialLocal: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", echo.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	env := &liveEnv{
		vaultURL:  vaultURL,
		tokenFile: tokenFile,
		caFile:    caFile,
		mintCA:    ca,
		issuerHex: hex.EncodeToString(issuerPub),
		bioHex:    hex.EncodeToString(bioPub),
		addr:      srv.Addr(),
		serverID:  serverID,
		xferRoot:  xferRoot,
		adbEcho:   echo,
		stop: func() {
			_ = srv.Close()
			_ = echo.Close()
			_ = vsrv.Close()
			_ = cfs.Close()
		},
	}
	t.Cleanup(env.stop)
	return env
}

func (e *liveEnv) peerArgs() []string {
	return []string{
		"--addr", e.addr, "--server-id", e.serverID, "--node-id", "augsh-client",
		"--vault-url", e.vaultURL, "--vault-token-file", e.tokenFile,
		"--ca-cert", e.caFile, "--issuer-pub", e.issuerHex, "--bio-pub", e.bioHex, "--bio-key-id", "hw-key-live",
	}
}

func TestLiveWhoAmIExecTransferADBOverVaultAndPQmTLS(t *testing.T) {
	env := startLiveEnv(t)

	// whoami proves PQ-mTLS identity with live vault-minted certs.
	var out, errb bytes.Buffer
	if rc := run(append([]string{"whoami"}, env.peerArgs()...), &out, &errb); rc != 0 || !strings.Contains(out.String(), "WHOAMI_OK server=node-live-srv caller=augsh-client curve=X25519MLKEM768") {
		t.Fatalf("whoami rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}

	// run (exec.readonly) over vault-issued capability token.
	out.Reset()
	errb.Reset()
	args := append([]string{"run"}, env.peerArgs()...)
	args = append(args, "--", "uname")
	if rc := run(args, &out, &errb); rc != 0 || !strings.Contains(out.String(), "EXEC_OK server=node-live-srv scope=exec.readonly") {
		t.Fatalf("run rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}

	// A scope that requires biometric step-up without --bio-approve fails closed.
	out.Reset()
	errb.Reset()
	src := filepath.Join(t.TempDir(), "payload.bin")
	payload := bytes.Repeat([]byte("augshell-phase5-payload-"), 5000)
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	targs := append([]string{"transfer"}, env.peerArgs()...)
	targs = append(targs, "--src", src, "--dest", "incoming/payload.bin", "--scope", "fs.put")
	if rc := run(targs, &out, &errb); rc == 0 {
		t.Fatalf("fs.put without biometric must fail closed: out=%q err=%q", out.String(), errb.String())
	}
	if _, err := os.Stat(filepath.Join(env.xferRoot, "incoming", "payload.bin")); err == nil {
		t.Fatalf("payload must not exist after denied transfer")
	}

	// With --bio-approve the 60s hardware assertion bound to the exact file SHA-256 is issued and accepted.
	out.Reset()
	errb.Reset()
	targs = append(targs, "--bio-approve")
	if rc := run(targs, &out, &errb); rc != 0 || !strings.Contains(out.String(), "TRANSFER_OK dest=incoming/payload.bin") {
		t.Fatalf("transfer rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	got, err := os.ReadFile(filepath.Join(env.xferRoot, "incoming", "payload.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("transferred file mismatch err=%v len=%d want=%d", err, len(got), len(payload))
	}

	// adb: loopback-only bridge tunnels bytes to the device-side echo over PQ-mTLS.
	sbuf := &syncBuf{}
	ebuf := &syncBuf{}
	done := make(chan int, 1)
	aargs := append([]string{"adb"}, env.peerArgs()...)
	aargs = append(aargs, "--action", "logcat", "--listen", "127.0.0.1:0", "--max-conns", "1")
	go func() { done <- run(aargs, sbuf, ebuf) }()
	var listen string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		s := sbuf.String()
		if i := strings.Index(s, "listen="); i >= 0 {
			rest := s[i+len("listen="):]
			listen = strings.Fields(rest)[0]
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if listen == "" {
		t.Fatalf("adb tunnel never became ready out=%q err=%q", sbuf.String(), ebuf.String())
	}
	host, _, _ := net.SplitHostPort(listen)
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		t.Fatalf("adb bridge bound non-loopback %q", listen)
	}
	c, err := net.DialTimeout("tcp", listen, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("ping-adb")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping-adb" {
		t.Fatalf("adb echo mismatch buf=%q err=%v", buf, err)
	}
	_ = c.Close()
	select {
	case rc := <-done:
		if rc != 0 {
			t.Fatalf("adb rc=%d err=%q", rc, ebuf.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("adb did not exit after --max-conns 1")
	}

	// adb.install (biometric scope) without a bio assertion/APK hash is refused before any listener is exposed.
	out.Reset()
	errb.Reset()
	iargs := append([]string{"adb"}, env.peerArgs()...)
	iargs = append(iargs, "--action", "install", "--listen", "127.0.0.1:0", "--max-conns", "1")
	if rc := run(iargs, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "ADB_") {
		t.Fatalf("adb install without bio must be refused rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
}

func TestLiveRefusals(t *testing.T) {
	var out, errb bytes.Buffer

	// Port 22 and 5555 peers refused before any network activity.
	for _, addr := range []string{"127.0.0.1:22", "127.0.0.1:5555"} {
		out.Reset()
		errb.Reset()
		rc := run([]string{"whoami", "--addr", addr, "--server-id", "node-x", "--vault-url", "http://127.0.0.1:1", "--vault-token-file", "/nonexistent"}, &out, &errb)
		if rc == 0 {
			t.Fatalf("addr %s must be refused", addr)
		}
	}

	// Non-loopback ADB listen refused.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"adb", "--addr", "100.64.0.1:8443", "--server-id", "node-x", "--listen", "0.0.0.0:0"}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "ADB_LISTEN_REFUSED") {
		t.Fatalf("non-loopback listen must be refused rc=%d err=%q", rc, errb.String())
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"adb", "--addr", "100.64.0.1:8443", "--server-id", "node-x", "--listen", "127.0.0.1:5555"}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "ADB_LISTEN_REFUSED") {
		t.Fatalf("listen :5555 must be refused rc=%d err=%q", rc, errb.String())
	}

	// Secret files with group/other or exec bits, or symlinks, are refused.
	dir := t.TempDir()
	bad := writeSecret(t, dir, "bad.token", "0123456789abcdef-token", 0o644)
	if _, err := vault.ResolveClient("", "http://127.0.0.1:1", bad); err == nil {
		t.Fatalf("0644 token file must be refused")
	}
	exec := writeSecret(t, dir, "exec.token", "0123456789abcdef-token", 0o700)
	if _, err := vault.ReadStrictSecretFile(exec); err == nil {
		t.Fatalf("0700 secret file must be refused")
	}
	good := writeSecret(t, dir, "good.token", "0123456789abcdef-token", 0o400)
	if v, err := vault.ReadStrictSecretFile(good); err != nil || v != "0123456789abcdef-token" {
		t.Fatalf("0400 secret file must be accepted: %q %v", v, err)
	}
	link := filepath.Join(dir, "link.token")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.ReadStrictSecretFile(link); err == nil {
		t.Fatalf("symlink secret file must be refused")
	}

	// exec without argv or without credentials refuses.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"run", "--addr", "127.0.0.1:9", "--server-id", "node-x"}, &out, &errb); rc == 0 {
		t.Fatalf("run without argv must fail")
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"run", "--addr", "127.0.0.1:9", "--server-id", "node-x", "--", "uname"}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "credentials required") {
		t.Fatalf("run without credentials must fail closed rc=%d err=%q", rc, errb.String())
	}
}

// Static credential mode: a PEM private key is multi-line. The old single-line secret reader refused every PEM key, so
// `augsh --cert --key` could never run; the byte reader keeps the descriptor and mode rules and accepts a PEM.
func TestStaticPEMKeyModeWorksAndKeepsTheModeRule(t *testing.T) {
	env := startLiveEnv(t)
	dir := t.TempDir()
	pair, leaf, err := env.mintCA.Mint("augsh-static", 10*time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "leaf.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	keyPath := writeSecret(t, dir, "leaf.key", strings.TrimSuffix(keyPEM, "\n"), 0o600)
	args := func(key string) []string {
		return []string{"whoami", "--addr", env.addr, "--server-id", env.serverID, "--node-id", "augsh-static",
			"--ca-cert", env.caFile, "--cert", certPath, "--key", key}
	}
	var out, errb bytes.Buffer
	if rc := run(args(keyPath), &out, &errb); rc != 0 || !strings.Contains(out.String(), "WHOAMI_OK") {
		t.Fatalf("static PEM key whoami rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	loose := writeSecret(t, dir, "loose.key", strings.TrimSuffix(keyPEM, "\n"), 0o644)
	out.Reset()
	errb.Reset()
	if rc := run(args(loose), &out, &errb); rc == 0 || !strings.Contains(errb.String(), "--key refused") {
		t.Fatalf("0644 key must be refused rc=%d err=%q", rc, errb.String())
	}
}

// SIGINT with an IDLE bridged pair (local client connected, nothing sent, device echo silent): augsh adb must
// cancel the bridge and exit instead of waiting for either end to close.
func TestADBSignalEndsWhileABridgeIsIdle(t *testing.T) {
	env := startLiveEnv(t)
	sbuf, ebuf := &syncBuf{}, &syncBuf{}
	done := make(chan int, 1)
	aargs := append([]string{"adb"}, env.peerArgs()...)
	aargs = append(aargs, "--action", "logcat", "--listen", "127.0.0.1:0")
	go func() { done <- run(aargs, sbuf, ebuf) }()
	var listen string
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if s := sbuf.String(); strings.Contains(s, "listen=") {
			listen = strings.Fields(s[strings.Index(s, "listen=")+len("listen="):])[0]
			break
		}
	}
	if listen == "" {
		t.Fatalf("adb tunnel never ready out=%q err=%q", sbuf.String(), ebuf.String())
	}
	c, err := net.DialTimeout("tcp", listen, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(500 * time.Millisecond) // let the accept loop start the (idle) bridge
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case rc := <-done:
		if rc != 0 {
			t.Fatalf("adb rc=%d err=%q", rc, ebuf.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("augsh adb did not exit on SIGINT while a bridge was idle (RED before context-aware Bridge)")
	}
}
