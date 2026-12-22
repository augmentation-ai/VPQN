// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// MaxCredentialFileBytes bounds every credential or trust-anchor file read.
const MaxCredentialFileBytes = 64 * 1024

var (
	ErrCredentialSymlink = errors.New("vault: credential file must not be a symlink")
	ErrCredentialMode    = errors.New("vault: secret file mode must be exactly 0600 or 0400")
	ErrCredentialOwner   = errors.New("vault: secret file must be owned by the current user")
	ErrCredentialLinks   = errors.New("vault: secret file must not have other hard links")
	ErrCredentialType    = errors.New("vault: credential file must be a regular file")
	ErrCredentialSize    = errors.New("vault: credential file exceeds the size limit")
	ErrTrustFileMode     = errors.New("vault: trust file must not be group- or world-writable")
	ErrTrustFileOwner    = errors.New("vault: trust file must be owned by the current user or root")
)

// afterOpenHook runs between open and the first fstat. Tests use it to swap the path under the process; it is nil in
// production.
var afterOpenHook func()

// afterReadHook runs between reading the secret file and the post-read fstat check. Tests use it to inject a
// concurrent hardlink or chmod; it is nil in production.
var afterReadHook func()

// euidFn is the identity files must belong to. Tests replace it to prove the foreign-owner refusal without a second
// uid; it is os.Geteuid in production.
var euidFn = os.Geteuid

type fileKind int

const (
	kindPublic fileKind = iota // size-bounded regular file, no owner/mode rule (not used for trust pins any more)
	kindSecret                 // 0400/0600, owned by the caller, single link
	kindTrust                  // trust pin: regular, owned by the caller or root, no group/other write bit, single link
)

// readDescriptor opens path once (O_NOFOLLOW, so a symlink at the final component is refused by the kernel) and runs
// every check and the read on that one descriptor. The old Lstat-then-ReadFile pair let the path be swapped for a
// different file between the check and the read.
func readDescriptor(path string, kind fileKind) ([]byte, error) {
	if path == "" || strings.TrimSpace(path) != path || len(path) > 4096 {
		return nil, errors.New("vault: invalid credential file path")
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return nil, errors.New("vault: control character in credential file path")
		}
	}
	secret := kind == kindSecret
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, ErrCredentialSymlink
		}
		return nil, err
	}
	defer f.Close()
	if afterOpenHook != nil {
		afterOpenHook()
	}
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrCredentialType
	}
	if kind == kindTrust {
		// A pin file another user can write is a pin another user can replace; refuse it before reading.
		if fi.Mode().Perm()&0o022 != 0 {
			return nil, ErrTrustFileMode
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if u := int(st.Uid); u != euidFn() && u != 0 {
				return nil, ErrTrustFileOwner
			}
			if st.Nlink > 1 {
				return nil, ErrCredentialLinks
			}
		}
	}
	if secret {
		if p := fi.Mode().Perm(); p != 0o400 && p != 0o600 {
			return nil, ErrCredentialMode
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if int(st.Uid) != euidFn() {
				return nil, ErrCredentialOwner
			}
			// >1 is a hard-link alias of a file elsewhere; 0 only means the path was rotated away after our open.
			if st.Nlink > 1 {
				return nil, ErrCredentialLinks
			}
		}
	}
	if fi.Size() > MaxCredentialFileBytes {
		return nil, ErrCredentialSize
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxCredentialFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxCredentialFileBytes {
		return nil, ErrCredentialSize
	}
	if secret {
		if afterReadHook != nil {
			afterReadHook()
		}
		// The same descriptor must still describe a regular, caller-owned, single-link 0600/0400 file after the read.
		fi2, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !fi2.Mode().IsRegular() {
			return nil, ErrCredentialType
		}
		if p := fi2.Mode().Perm(); p != 0o400 && p != 0o600 {
			return nil, ErrCredentialMode
		}
		if st2, ok := fi2.Sys().(*syscall.Stat_t); ok {
			if int(st2.Uid) != euidFn() {
				return nil, ErrCredentialOwner
			}
			if st2.Nlink > 1 {
				return nil, ErrCredentialLinks
			}
		}
	}
	return raw, nil
}

// ReadStrictSecretFile reads a regular, non-symlink, single-link, caller-owned 0600/0400 secret file through ONE
// file descriptor (open, fstat and read all use it). The value must be a single non-empty line.
func ReadStrictSecretFile(path string) (string, error) {
	raw, err := readDescriptor(path, kindSecret)
	if err != nil {
		return "", err
	}
	val := strings.TrimSpace(string(raw))
	if val == "" || strings.ContainsAny(val, "\r\n\x00") {
		return "", errors.New("vault: secret file must be single-line non-empty")
	}
	for i := 0; i < len(val); i++ {
		if val[i] < 0x20 || val[i] == 0x7f {
			return "", errors.New("vault: secret file value contains control character")
		}
	}
	return val, nil
}

// ReadStrictSecretBytes is ReadStrictSecretFile for multi-line secrets such as a PEM private key: the same
// descriptor checks, no NUL byte, non-empty. (ReadStrictSecretFile refuses newlines, so it cannot read a PEM.)
func ReadStrictSecretBytes(path string) ([]byte, error) {
	raw, err := readDescriptor(path, kindSecret)
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 || strings.ContainsRune(string(raw), 0) {
		return nil, errors.New("vault: secret file must be non-empty text without NUL")
	}
	return raw, nil
}

// ReadTrustFile reads a non-secret trust anchor (CA PEM, leaf PEM, public key file) with the same single-descriptor
// discipline: not a symlink, a regular file, size-bounded, owned by the caller or root, and not group- or
// world-writable (a trust pin that another user can rewrite is not a pin).
func ReadTrustFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("vault: empty trust file path")
	}
	return readDescriptor(path, kindTrust)
}

// ParseEd25519PubSpec parses a 64-hex Ed25519 public key given inline or as the path of a one-line file (read with
// the same single-descriptor discipline). A value that is neither valid hex nor a readable file is refused.
func ParseEd25519PubSpec(spec string) ([]byte, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("empty or malformed ed25519 public key")
	}
	for i := 0; i < len(spec); i++ {
		if spec[i] < 0x20 || spec[i] == 0x7f {
			return nil, errors.New("control character in ed25519 public key")
		}
	}
	decode := func(h string) ([]byte, bool) {
		h = strings.TrimSpace(h)
		if !isStrictLowerHex64(h) {
			return nil, false
		}
		b, err := hex.DecodeString(h)
		return b, err == nil && len(b) == 32
	}
	if b, ok := decode(spec); ok {
		return b, nil
	}
	raw, err := ReadTrustFile(spec)
	if err != nil {
		return nil, fmt.Errorf("invalid 64-hex ed25519 public key and not a readable file: %w", err)
	}
	if b, ok := decode(string(raw)); ok {
		return b, nil
	}
	return nil, errors.New("invalid 64-hex ed25519 public key")
}
