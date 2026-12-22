// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

// Package sandbox implements OS-level path confinement (via Go os.Root +
// symlink/FIFO/size guards) and least-privilege command sandboxing (strict
// read-only allowlist, scrubbed minimal environment, process-group timeout
// killing, and bounded output capture) for AugShell scoped capabilities.
package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	DefaultMaxReadBytes   int64 = 8 * 1024 * 1024
	DefaultMaxOutputBytes int   = 256 * 1024
	MaxOutputBytes        int   = 16 * 1024 * 1024
	DefaultExecTimeout          = 5 * time.Second
	MaxExecTimeout              = 30 * time.Second
	MaxArgs                     = 32
	MaxArgLen                   = 512
)

var (
	ErrSymlinkRefused    = errors.New("sandbox: symlink path refused")
	ErrHardlinkRefused   = errors.New("sandbox: hardlinked file (nlink != 1) refused")
	ErrPathEscape        = errors.New("sandbox: path escapes confined root")
	ErrNotRegularFile    = errors.New("sandbox: non-regular file refused")
	ErrFileTooLarge      = errors.New("sandbox: file exceeds maximum allowed size")
	ErrCommandRefused    = errors.New("sandbox: command or argument refused by policy")
	ErrInvalidArg        = errors.New("sandbox: invalid command argument")
	ErrTimeoutOutOfRange = errors.New("sandbox: timeout out of allowed bounds")
)

// ValidateRelativePath rejects absolute paths, NUL bytes, control chars,
// and any lexical traversal outside root.
func ValidateRelativePath(rel string) (string, error) {
	if rel == "" || len(rel) > 4096 || strings.TrimSpace(rel) != rel {
		return "", ErrPathEscape
	}
	for i := 0; i < len(rel); i++ {
		c := rel[i]
		if c < 0x20 || c == 0x7f {
			return "", ErrPathEscape
		}
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") || strings.ContainsRune(rel, '\\') {
		return "", ErrPathEscape
	}
	cleaned := filepath.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", ErrPathEscape
	}
	return cleaned, nil
}

// ValidateRootDir checks that dir is an existing, non-symlink directory.
func ValidateRootDir(dir string) (string, error) {
	if dir == "" || strings.TrimSpace(dir) != dir {
		return "", ErrPathEscape
	}
	for i := 0; i < len(dir); i++ {
		if dir[i] < 0x20 || dir[i] == 0x7f {
			return "", ErrPathEscape
		}
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", ErrSymlinkRefused
	}
	if !fi.IsDir() {
		return "", errors.New("sandbox: root path is not a directory")
	}
	return filepath.Abs(dir)
}

// ConfinedFS wraps Go's os.Root to enforce kernel-assisted path confinement
// with fail-closed symlink, FIFO/device, and size bounds checks.
type ConfinedFS struct {
	rootDir string
	root    *os.Root
}

// OpenConfinedFS opens dir as a confined filesystem root.
func OpenConfinedFS(dir string) (*ConfinedFS, error) {
	abs, err := ValidateRootDir(dir)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	return &ConfinedFS{rootDir: abs, root: r}, nil
}

// RootDir returns the absolute root path.
func (c *ConfinedFS) RootDir() string {
	if c == nil {
		return ""
	}
	return c.rootDir
}

// Close releases the underlying os.Root file descriptor.
func (c *ConfinedFS) Close() error {
	if c == nil || c.root == nil {
		return nil
	}
	return c.root.Close()
}

func (c *ConfinedFS) rejectSymlinkComponents(cleaned string) error {
	if c == nil || c.root == nil {
		return errors.New("sandbox: confined fs is nil or closed")
	}
	parts := strings.Split(filepath.ToSlash(cleaned), "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		fi, err := c.root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return ErrSymlinkRefused
		}
	}
	return nil
}

func checkSingleLink(fi os.FileInfo) error {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return ErrHardlinkRefused
	}
	return nil
}

// ReadFile reads a regular file strictly inside the confined root, refusing
// symlinks, hardlinks (nlink != 1), directories, FIFOs, devices, traversal,
// and files larger than maxBytes.
func (c *ConfinedFS) ReadFile(rel string, maxBytes int64) ([]byte, error) {
	if c == nil || c.root == nil {
		return nil, errors.New("sandbox: confined fs is nil or closed")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxReadBytes
	}
	if maxBytes == math.MaxInt64 {
		maxBytes = math.MaxInt64 - 1
	}
	cleaned, err := ValidateRelativePath(rel)
	if err != nil {
		return nil, err
	}
	if err := c.rejectSymlinkComponents(cleaned); err != nil {
		return nil, err
	}
	fi, err := c.root.Lstat(cleaned)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlinkRefused
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNotRegularFile
	}
	if err := checkSingleLink(fi); err != nil {
		return nil, err
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrFileTooLarge, fi.Size(), maxBytes)
	}
	f, err := c.root.OpenFile(cleaned, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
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
	if err := checkSingleLink(stat); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrFileTooLarge
	}
	return data, nil
}

// WriteFileAtomic writes data atomically inside the confined root with strict
// symlink refusal across every parent component and the destination itself.
func (c *ConfinedFS) WriteFileAtomic(rel string, data []byte, perm os.FileMode) error {
	if c == nil || c.root == nil {
		return errors.New("sandbox: confined fs is nil or closed")
	}
	if perm == 0 {
		perm = 0o600
	}
	if perm&0o7000 != 0 || perm&^os.ModePerm != 0 {
		return fmt.Errorf("sandbox: special permission bits refused: %#o", perm)
	}
	cleaned, err := ValidateRelativePath(rel)
	if err != nil {
		return err
	}
	if err := c.rejectSymlinkComponents(cleaned); err != nil {
		return err
	}
	parent := filepath.Dir(cleaned)
	if parent != "." {
		parts := strings.Split(filepath.ToSlash(parent), "/")
		cur := ""
		for _, p := range parts {
			if cur == "" {
				cur = p
			} else {
				cur = cur + "/" + p
			}
			if fi, err := c.root.Lstat(cur); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					return ErrSymlinkRefused
				}
				if !fi.IsDir() {
					return errors.New("sandbox: parent component is not a directory")
				}
			} else if errors.Is(err, os.ErrNotExist) {
				if mkErr := c.root.Mkdir(cur, 0o700); mkErr != nil {
					return mkErr
				}
			} else {
				return err
			}
		}
	}
	if fi, err := c.root.Lstat(cleaned); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return ErrNotRegularFile
		}
		if err := checkSingleLink(fi); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpRel := filepath.Join(parent, fmt.Sprintf(".augshell-tmp-%d-%x", os.Getpid(), rnd))
	tmpRel = filepath.Clean(tmpRel)
	f, err := c.root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = c.root.Remove(tmpRel)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// os.Root.Rename is available in Go 1.25+; keep everything strictly rooted.
	if err := c.root.Rename(tmpRel, cleaned); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// readonlyAllowlist defines the strict non-mutating binary allowlist for
// exec.readonly and svc.status scopes.
var readonlyAllowlist = map[string]bool{
	"uname":     true,
	"uptime":    true,
	"df":        true,
	"free":      true,
	"ls":        true,
	"stat":      true,
	"id":        true,
	"hostname":  true,
	"date":      true,
	"ps":        true,
	"ss":        true,
	"systemctl": true,
	"echo":      true,
}

var systemctlReadonlySubcommands = map[string]bool{
	"status":     true,
	"is-active":  true,
	"is-enabled": true,
	"list-units": true,
}

// ValidateReadonlyArgv enforces strict non-mutating command policy for
// exec.readonly and svc.status scopes.
func ValidateReadonlyArgv(argv []string) error {
	if len(argv) == 0 || len(argv) > MaxArgs {
		return ErrInvalidArg
	}
	for _, a := range argv {
		if a == "" || len(a) > MaxArgLen {
			return ErrInvalidArg
		}
		for i := 0; i < len(a); i++ {
			c := a[i]
			if c < 0x20 || c == 0x7f {
				return ErrInvalidArg
			}
		}
	}
	bin := argv[0]
	if strings.ContainsAny(bin, "/\\") {
		return fmt.Errorf("%w: absolute or relative binary path not allowed in readonly scope: %q", ErrCommandRefused, bin)
	}
	if !readonlyAllowlist[bin] {
		return fmt.Errorf("%w: binary %q not in exec.readonly allowlist", ErrCommandRefused, bin)
	}
	if bin == "systemctl" {
		if len(argv) < 2 || !systemctlReadonlySubcommands[argv[1]] {
			return fmt.Errorf("%w: systemctl only permits status/is-active/is-enabled/list-units", ErrCommandRefused)
		}
		for _, a := range argv[2:] {
			flag := a
			if eq := strings.IndexByte(a, '='); eq >= 0 {
				flag = a[:eq]
			}
			if flag == "--root" || flag == "--roo" ||
				flag == "--host" || flag == "--hos" || flag == "--ho" ||
				flag == "--machine" || flag == "--machin" || flag == "--machi" ||
				flag == "--mach" || flag == "--mac" || flag == "--ma" ||
				strings.HasPrefix(a, "-H") || strings.HasPrefix(a, "-M") {
				return fmt.Errorf("%w: systemctl flag %q refused in readonly scope", ErrCommandRefused, a)
			}
		}
	}
	for _, a := range argv[1:] {
		if strings.ContainsAny(a, ";|&`$<>") {
			return fmt.Errorf("%w: shell metacharacter refused in %q", ErrCommandRefused, a)
		}
	}
	return nil
}

// ExecResult captures sandboxed process output and exit metadata.
type ExecResult struct {
	Stdout    string
	Stderr    string
	ExitCode  int
	Truncated bool
	TimedOut  bool
}

// ExecSandbox executes validated commands inside a confined working directory
// with scrubbed environment, process-group timeout termination, and bounded output.
type ExecSandbox struct {
	WorkDir        string
	Timeout        time.Duration
	MaxOutputBytes int
}

type boundedBuffer struct {
	limit     int
	buf       bytes.Buffer
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b == nil {
		return 0, errors.New("sandbox: bounded buffer is nil")
	}
	if b.limit <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

// RunReadonly validates argv against the exec.readonly policy and executes it
// with scrubbed environment, process-group isolation, timeout, and output bounds.
func (s *ExecSandbox) RunReadonly(ctx context.Context, argv []string) (ExecResult, error) {
	if err := ValidateReadonlyArgv(argv); err != nil {
		return ExecResult{}, err
	}
	return s.runDirect(ctx, argv)
}

// RunPrivileged validates basic argv hygiene (for already biometric-verified
// exec.privileged requests) and executes with scrubbed env, pgid kill, and bounds.
func (s *ExecSandbox) RunPrivileged(ctx context.Context, argv []string) (ExecResult, error) {
	if len(argv) == 0 || len(argv) > MaxArgs {
		return ExecResult{}, ErrInvalidArg
	}
	for _, a := range argv {
		if a == "" || len(a) > MaxArgLen {
			return ExecResult{}, ErrInvalidArg
		}
		for i := 0; i < len(a); i++ {
			if a[i] < 0x20 || a[i] == 0x7f {
				return ExecResult{}, ErrInvalidArg
			}
		}
	}
	return s.runDirect(ctx, argv)
}

func (s *ExecSandbox) runDirect(ctx context.Context, argv []string) (ExecResult, error) {
	if s == nil {
		return ExecResult{}, errors.New("sandbox: exec sandbox is nil")
	}
	if ctx == nil {
		return ExecResult{}, errors.New("sandbox: nil context")
	}
	timeout := s.Timeout
	if timeout == 0 {
		timeout = DefaultExecTimeout
	}
	if timeout < 0 || timeout > MaxExecTimeout {
		return ExecResult{}, ErrTimeoutOutOfRange
	}
	maxOut := s.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = DefaultMaxOutputBytes
	}
	if maxOut > MaxOutputBytes {
		return ExecResult{}, fmt.Errorf("sandbox: MaxOutputBytes %d exceeds max %d", maxOut, MaxOutputBytes)
	}
	workDir := s.WorkDir
	if workDir != "" {
		var err error
		workDir, err = ValidateRootDir(workDir)
		if err != nil {
			return ExecResult{}, err
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	// Scrubbed minimal environment: ZERO caller secrets or tokens inherited.
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"LANG=C",
		"LC_ALL=C",
		"TZ=UTC",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 500 * time.Millisecond

	outBuf := &boundedBuffer{limit: maxOut}
	errBuf := &boundedBuffer{limit: maxOut}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf

	err := cmd.Run()
	res := ExecResult{
		Stdout:    outBuf.buf.String(),
		Stderr:    errBuf.buf.String(),
		Truncated: outBuf.truncated || errBuf.truncated,
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.ExitCode = 124
		return res, context.DeadlineExceeded
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}
