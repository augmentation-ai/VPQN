// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

//go:build linux

package vault

import (
	"errors"
	"net"
	"syscall"
)

var getsockoptUcredFn = syscall.GetsockoptUcred

// peerUID returns the uid of the process on the other end of an AF_UNIX connection (SO_PEERCRED), read from the
// kernel for this very connection.
func peerUID(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("vault: not a unix connection")
	}
	sc, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := sc.Control(func(fd uintptr) {
		cred, cerr = getsockoptUcredFn(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	if cred == nil {
		return 0, errors.New("vault: kernel returned nil peer credential")
	}
	return int(cred.Uid), nil
}
