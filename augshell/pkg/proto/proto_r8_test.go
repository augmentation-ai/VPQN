// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augshell/pkg/biometric"
	"github.com/augmentation-ai/augshell/pkg/blake3"
	"github.com/augmentation-ai/augshell/pkg/capability"
	"github.com/augmentation-ai/augshell/pkg/cert"
	"github.com/augmentation-ai/augshell/pkg/transfer"
)

// r8Open reports whether the server still holds a silent TCP connection open (a closed one reads EOF or a reset).
func r8Open(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// N1 (r7 follow-up): a second put of an already-received chunk must be refused by the received-chunk
// rule itself, not only by an exhausted byte budget. The manifest has two 1 KiB chunks, so after the first put
// 1 KiB of budget is still free: only the received-chunk check can refuse the repeat, and the budget must not move.
func TestR8DuplicateChunkRefusedBudgetUnchanged(t *testing.T) {
	srv, cli, issuerPriv, hwPriv, store, _, now := startR7CustomServer(t, nil)
	ctx := context.Background()
	tok, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeFSPut}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	chunkC := bytes.Repeat([]byte("C"), 1024)
	chunkD := bytes.Repeat([]byte("D"), 1024)
	compC, _ := transfer.CompressChunk(chunkC)
	compD, _ := transfer.CompressChunk(chunkD)
	src := filepath.Join(t.TempDir(), "two.bin")
	if err := os.WriteFile(src, bytes.Join([][]byte{chunkC, chunkD}, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transfer.BuildManifest(src, 1024)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := cli.rpc(ctx, srv.Addr(), Request{Method: MethodTransferPlan, Scope: capability.ScopeFSPut, Token: tok, Manifest: &m})
	if err != nil || !plan.OK || plan.SessionMaxBytes != 2048 {
		t.Fatalf("plan: %+v err=%v", plan, err)
	}
	bio, err := biometric.Sign(hwPriv, "hw-key-r7c", capability.ScopeFSPut, "node-r7c-cli", "node-r7c-srv", m.FileSHA256, now, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	put := func(raw, comp []byte) Response {
		t.Helper()
		r, err := cli.rpc(ctx, srv.Addr(), Request{
			Method: MethodTransferPut, Scope: capability.ScopeFSPut, Token: tok, Biometric: &bio,
			TransferSessionID: plan.TransferSessionID, ChunkSHA256: shaHexR7(raw), ChunkBLAKE3: blake3.Sum256Hex(raw), ChunkCompressed: comp,
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	remaining := func() (int64, bool) {
		srv.sessMu.Lock()
		sess := srv.sessions[plan.TransferSessionID]
		srv.sessMu.Unlock()
		if sess == nil {
			t.Fatal("session vanished")
		}
		sess.mu.Lock()
		defer sess.mu.Unlock()
		return sess.remainingBytes, sess.receivedChunks[shaHexR7(chunkC)]
	}
	if r := put(chunkC, compC); !r.OK {
		t.Fatalf("first put of C: %+v", r)
	}
	if rem, got := remaining(); rem != 1024 || !got {
		t.Fatalf("after first put remaining=%d received(C)=%v want 1024 true", rem, got)
	}
	dup := put(chunkC, compC)
	if dup.OK || !strings.Contains(dup.Error, ErrTransferQuotaExceeded.Error()) {
		t.Fatalf("a second put of an already-received chunk must be refused with %q, got %+v", ErrTransferQuotaExceeded, dup)
	}
	if rem, got := remaining(); rem != 1024 || !got {
		t.Fatalf("a refused repeat changed the session: remaining=%d received(C)=%v want 1024 true", rem, got)
	}
	if r := put(chunkD, compD); !r.OK {
		t.Fatalf("D must still fit after the refused repeat: %+v", r)
	}
	if rem, _ := remaining(); rem != 0 {
		t.Fatalf("remaining=%d after both chunks, want 0", rem)
	}
	if !store.Has(shaHexR7(chunkC)) || !store.Has(shaHexR7(chunkD)) {
		t.Fatal("chunks missing from the store")
	}
}

// N2: one source IP cannot hold every pre-handshake slot. The cap is checked at accept, before the handshake stall.
func TestR8PreAuthCapPerSourceIP(t *testing.T) {
	srv, cli, _, _, _, _, _ := startR7CustomServer(t, func(c *ServerConfig) {
		c.MaxPreAuthPerIP = 3
		c.MaxConns = 64
		c.HandshakeTimeout = 5 * time.Second
	})
	var silent []net.Conn
	for i := 0; i < 6; i++ {
		c, err := net.DialTimeout("tcp", srv.Addr(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		silent = append(silent, c)
	}
	time.Sleep(300 * time.Millisecond)
	open := 0
	for _, c := range silent {
		if r8Open(c) {
			open++
		}
	}
	if open != 3 {
		t.Fatalf("with MaxPreAuthPerIP=3 and 6 silent connections from one IP, %d stayed open, want exactly 3", open)
	}
	for _, c := range silent {
		_ = c.Close()
	}
	// the slots are given back when the held connections end: a legitimate client from the same IP works again
	time.Sleep(300 * time.Millisecond)
	okCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if resp, err := cli.WhoAmI(okCtx, srv.Addr()); err != nil || !resp.OK {
		t.Fatalf("WhoAmI did not recover after the silent connections ended: %+v err=%v", resp, err)
	}
}

// N2 (boundary): the pre-auth slot is returned once the peer's certificate is verified, so authenticated idle
// connections do not count against the cap (cap 1, three authenticated connections held at once).
func TestR8PreAuthSlotReleasedAfterCertVerified(t *testing.T) {
	srv, cli, _, _, _, _, _ := startR7CustomServer(t, func(c *ServerConfig) {
		c.MaxPreAuthPerIP = 1
		c.FrameReadTimeout = 10 * time.Second
	})
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		tc, err := cli.dial(ctx, srv.Addr())
		cancel()
		if err != nil {
			t.Fatalf("authenticated connection %d refused while earlier ones were idle after their handshake: %v", i+1, err)
		}
		held = append(held, tc)
		time.Sleep(200 * time.Millisecond)
	}
	for i, c := range held {
		if !r8Open(c) {
			t.Fatalf("authenticated connection %d was closed by the server", i+1)
		}
	}
}

// N5: TransferPlan needs only a token, so one token may hold only MaxSessionsPerToken open sessions.
func TestR8PerTokenSessionCap(t *testing.T) {
	srv, cli, issuerPriv, _, _, _, now := startR7CustomServer(t, func(c *ServerConfig) {
		c.MaxSessionsPerToken = 2
		c.MaxTransferSessions = 16
	})
	ctx := context.Background()
	mint := func() capability.Token {
		tok, err := capability.Mint(issuerPriv, "op", "node-r7c-cli", "node-r7c-srv", []string{capability.ScopeFSPut}, now, 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	src := filepath.Join(t.TempDir(), "p.bin")
	if err := os.WriteFile(src, bytes.Repeat([]byte("P"), 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transfer.BuildManifest(src, 1024)
	if err != nil {
		t.Fatal(err)
	}
	plan := func(tok capability.Token) Response {
		t.Helper()
		r, err := cli.rpc(ctx, srv.Addr(), Request{Method: MethodTransferPlan, Scope: capability.ScopeFSPut, Token: tok, Manifest: &m})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	a, b := mint(), mint()
	if a.TokenID == b.TokenID {
		t.Fatal("two minted tokens share a TokenID")
	}
	first := plan(a)
	if !first.OK || !plan(a).OK {
		t.Fatal("the first two sessions of one token must be allowed")
	}
	if r := plan(a); r.OK || !strings.Contains(r.Error, ErrTransferQuotaExceeded.Error()) {
		t.Fatalf("a third open session for the same token must be refused with %q, got %+v", ErrTransferQuotaExceeded, r)
	}
	if r := plan(b); !r.OK {
		t.Fatalf("another token must not be starved by the first token's sessions: %+v", r)
	}
	srv.deleteTransferSession(first.TransferSessionID)
	if r := plan(a); !r.OK {
		t.Fatalf("closing a session must give its slot back to the token: %+v", r)
	}
}

// N3: every response frame to an authenticated peer is written under a write deadline. net.Pipe has no buffer, so a
// peer that never reads blocks the write at once.
func TestR8ReplyHonoursWriteDeadline(t *testing.T) {
	srv, _, _, _, _, _, _ := startR7CustomServer(t, func(c *ServerConfig) { c.FrameWriteTimeout = 200 * time.Millisecond })
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- srv.reply(a, Response{OK: true}) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a write to a peer that never reads must fail at the write deadline")
		}
		if el := time.Since(start); el < 150*time.Millisecond || el > 3*time.Second {
			t.Fatalf("write ended after %v, want about the 200ms deadline", el)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reply blocked on a peer that never reads (no write deadline)")
	}
}

// N3 (coverage, r9/r10: AST based): no code in package proto may put bytes on a connection except through
// (*Server).reply (which arms the write deadline first), the frame encoder writeFrame itself, and the methods of
// *Client (the client side of the same frame format). Every other function body (including nested closures) and
// package-level variable initializer is searched for any writeFrame reference or Write*/Copy*/Fprint*/writer-wrapper
// selector, whether called directly, parenthesized, or extracted as a stored method/function value.
func isForbiddenWriteName(name string) bool {
	switch name {
	case "writeFrame", "Write", "WriteString", "WriteTo", "ReadFrom",
		"Copy", "CopyN", "CopyBuffer", "Fprint", "Fprintf", "Fprintln",
		"NewWriter", "NewEncoder", "MultiWriter", "MethodByName", "SyscallConn":
		return true
	}
	return false
}

func r9WriteViolations(fset *token.FileSet, f *ast.File) (violations []string, replyCalls int) {
	inspectNode := func(root ast.Node, where string, countReply, checkWrites bool) {
		selIdents := map[*ast.Ident]bool{}
		ast.Inspect(root, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				if !countReply {
					return true
				}
				fun := node.Fun
				for {
					p, ok := fun.(*ast.ParenExpr)
					if !ok {
						break
					}
					fun = p.X
				}
				if sel, ok := fun.(*ast.SelectorExpr); ok {
					if x, ok := sel.X.(*ast.Ident); ok && x.Name == "s" && sel.Sel.Name == "reply" {
						replyCalls++
					}
				}
			case *ast.SelectorExpr:
				selIdents[node.Sel] = true
				if checkWrites && isForbiddenWriteName(node.Sel.Name) {
					violations = append(violations, fset.Position(node.Pos()).String()+": "+node.Sel.Name+" in "+where)
				}
			case *ast.Ident:
				if checkWrites && !selIdents[node] && node.Name == "writeFrame" {
					violations = append(violations, fset.Position(node.Pos()).String()+": writeFrame in "+where)
				}
			}
			return true
		})
	}

	for _, d := range f.Decls {
		switch decl := d.(type) {
		case *ast.FuncDecl:
			if decl.Body == nil {
				continue
			}
			recv := ""
			if decl.Recv != nil && len(decl.Recv.List) == 1 {
				t := decl.Recv.List[0].Type
				if st, ok := t.(*ast.StarExpr); ok {
					t = st.X
				}
				if id, ok := t.(*ast.Ident); ok {
					recv = id.Name
				}
			}
			allowed := (recv == "" && decl.Name.Name == "writeFrame") ||
				(recv == "Server" && decl.Name.Name == "reply") ||
				recv == "Client"
			inspectNode(decl.Body, recv+"."+decl.Name.Name, recv == "Server", !allowed)
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, val := range vs.Values {
					inspectNode(val, "package-init", false, true)
				}
			}
		}
	}
	return violations, replyCalls
}

func TestR8NoServerHandlerWritesWithoutDeadline(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg, ok := pkgs["proto"]
	if !ok {
		t.Fatal("package proto not found")
	}
	total := 0
	for name, f := range pkg.Files {
		v, n := r9WriteViolations(fset, f)
		total += n
		for _, x := range v {
			t.Errorf("%s: server write outside (*Server).reply (no write deadline): %s", name, x)
		}
	}
	if total < 30 {
		t.Fatalf("only %d s.reply calls found in Server methods, expected the full set", total)
	}
}

// RED control for the AST guard: the checker must flag a bypass written in each shape the old string grep
// missed (another connection variable name, a direct Write, a closure inside a Server method, a helper
// function outside any Server method) and must pass a clean reply-only handler.
func TestR9WriteGuardFlagsBypasses(t *testing.T) {
	const bad = `package proto
func (s *Server) a(c net.Conn) { _ = writeFrame(c, 1) }
func (s *Server) b(c net.Conn) { _, _ = c.Write(nil) }
func (s *Server) c(c net.Conn) { go func() { _ = writeFrame(c, 1) }() }
func helper(c net.Conn)        { _, _ = io.WriteString(c, "x") }
func (s *Server) d(c net.Conn) { _, _ = io.Copy(c, nil) }
func (s *Server) e(c net.Conn) { _, _ = fmt.Fprintf(c, "x") }
`
	const good = `package proto
func (s *Server) reply(c net.Conn, v any) error { return writeFrame(c, v) }
func (s *Server) a(c net.Conn)                  { _ = s.reply(c, 1) }
func (cl *Client) b(c net.Conn)                 { _ = writeFrame(c, 1) }
func writeFrame(w io.Writer, v any) error       { _, err := w.Write(nil); return err }
`
	run := func(src string) ([]string, int) {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		return r9WriteViolations(fset, f)
	}
	if v, _ := run(bad); len(v) != 6 {
		t.Fatalf("expected 6 violations in the bypass sample, got %d: %v", len(v), v)
	}
	if v, n := run(good); len(v) != 0 || n != 1 {
		t.Fatalf("clean sample: violations=%v replyCalls=%d, want none and 1", v, n)
	}
}

// N2 (r10 audit follow-up on r9): the AST write guard must also catch stored method values
// (e.g. f := tc.Write; _, _ = f(nil)), method expressions, stored function values, parenthesized
// calls, and package-level variable initializers.
func TestR10WriteGuardFlagsStoredMethodValues(t *testing.T) {
	const bad = `package proto
var pkgBypass = (*tls.Conn).Write
func (s *Server) a(tc *tls.Conn) { f := tc.Write; _, _ = f(nil) }
func (s *Server) b(c net.Conn)   { w := writeFrame; _ = w(c, 1) }
func (s *Server) c(c net.Conn)   { fn := io.WriteString; _, _ = fn(c, "x") }
func (s *Server) d(tc *tls.Conn) { g := (*tls.Conn).Write; _, _ = g(tc, nil) }
func (s *Server) e(c net.Conn)   { _, _ = (c.Write)(nil) }
func (s *Server) f(c net.Conn)   { _ = (writeFrame)(c, 1) }
`
	const good = `package proto
func (s *Server) reply(c net.Conn, v any) error { return writeFrame(c, v) }
func (s *Server) a(c net.Conn)                  { _ = s.reply(c, 1) }
func (s *Server) b(c net.Conn)                  { fn := s.reply; _ = fn(c, 1) }
`
	run := func(src string) ([]string, int) {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "r10_red.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		return r9WriteViolations(fset, f)
	}
	if v, _ := run(bad); len(v) != 7 {
		t.Fatalf("expected 7 violations (stored method/fn values, method expr, paren calls, pkg var), got %d: %v", len(v), v)
	}
	if v, n := run(good); len(v) != 0 || n != 1 {
		t.Fatalf("clean sample: violations=%v replyCalls=%d, want none and 1", v, n)
	}
}

// N4: adb_connect keeps its deadlines through the policy checks and the dial, and clears them only just before
// BridgeContext. The read deadline armed after the request frame (150 ms) has expired while the local dial sleeps
// 400 ms, so a read in the pre-bridge hook must fail at once; with the clear moved earlier it would block.
func TestR8ADBDeadlineClearedOnlyBeforeBridge(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	ca, err := cert.NewCA("adb-r8-ca", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	srvRot, err := cert.NewAutoRotator(ca, "device-r8", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBLogcat})
	if err != nil {
		t.Fatal(err)
	}
	cliRot, err := cert.NewAutoRotator(ca, "node-r8-cli", 10*time.Minute, 2*time.Minute, []string{capability.ScopeADBLogcat})
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hookRes := make(chan error, 1)
	localGot := make(chan string, 1)
	adbBeforeBridgeHook = func(c net.Conn) {
		res := make(chan error, 1)
		go func() { _, err := c.Read(make([]byte, 1)); res <- err }()
		select {
		case err := <-res:
			hookRes <- err
		case <-time.After(700 * time.Millisecond):
			hookRes <- nil
		}
	}
	t.Cleanup(func() { adbBeforeBridgeHook = nil })
	srv, err := StartServer("127.0.0.1:0", ServerConfig{
		NodeID: "device-r8", CA: ca, Rotator: srvRot, IssuerPub: issuerPub, NowFn: func() time.Time { return now },
		FrameReadTimeout:  150 * time.Millisecond,
		FrameWriteTimeout: 150 * time.Millisecond,
		ADBOpaqueStream:   true,
		ADBDialLocal: func(ctx context.Context) (net.Conn, error) {
			time.Sleep(400 * time.Millisecond)
			x, y := net.Pipe()
			go func() {
				buf := make([]byte, 16)
				if n, err := y.Read(buf); err == nil {
					localGot <- string(buf[:n])
				}
				_, _ = io.Copy(io.Discard, y)
			}()
			return x, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	tok, err := capability.Mint(issuerPriv, "operator", "node-r8-cli", "device-r8", []string{capability.ScopeADBLogcat}, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	cli := &Client{CA: ca, Rotator: cliRot, ExpectedServerID: "device-r8"}
	conn, err := cli.DialADB(context.Background(), srv.Addr(), tok, nil, capability.ScopeADBLogcat, "logcat", "")
	if err != nil {
		t.Fatalf("DialADB: %v", err)
	}
	defer conn.Close()
	select {
	case err := <-hookRes:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("before the bridge the read deadline must still be armed (and expired): read returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pre-bridge hook never ran")
	}
	// After the clear, the stream is a plain bridge: bytes sent well after both 150 ms deadlines would have expired
	// still reach the local side. A deadline that survives into the bridge cuts the stream.
	time.Sleep(400 * time.Millisecond)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	select {
	case got := <-localGot:
		if got != "ping" {
			t.Fatalf("local side got %q, want ping", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("bytes sent after the frame deadlines would have expired did not cross the bridge: the deadline was not cleared before BridgeContext")
	}
}

// The defaults are what protect an unconfigured daemon: pin them (and that each is a real bound).
func TestR8DefaultsAreBounded(t *testing.T) {
	s := &Server{}
	if got := s.maxPreAuthPerIP(); got != DefaultMaxPreAuthPerIP || got < 8 || got > 16 {
		t.Fatalf("maxPreAuthPerIP default = %d, want %d (8..16: 8 upload workers must fit, one host must not take all 64)", got, DefaultMaxPreAuthPerIP)
	}
	if got := s.frameWriteTimeout(); got != DefaultFrameWriteTimeout || got > time.Minute {
		t.Fatalf("frameWriteTimeout default = %v, want %v (<= 1 min)", got, DefaultFrameWriteTimeout)
	}
	if got := s.maxSessionsPerToken(); got != DefaultMaxSessionsPerToken || got > 8 {
		t.Fatalf("maxSessionsPerToken default = %d, want %d (<= 8)", got, DefaultMaxSessionsPerToken)
	}
}
