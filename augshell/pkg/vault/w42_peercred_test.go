// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"net"
	"os"
	"syscall"
	"testing"
)

func TestW42VaultPeerCredNilGuard(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	f0 := os.NewFile(uintptr(fds[0]), "sp0")
	f1 := os.NewFile(uintptr(fds[1]), "sp1")
	defer f1.Close()
	conn, err := net.FileConn(f0)
	_ = f0.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	orig := getsockoptUcredFn
	defer func() { getsockoptUcredFn = orig }()
	getsockoptUcredFn = func(int, int, int) (*syscall.Ucred, error) {
		return nil, nil
	}

	checks := 0
	for i := 0; i < 23000; i++ {
		if _, err := peerUID(conn); err == nil {
			t.Fatalf("iter %d: expected error when GetsockoptUcred returns nil cred", i)
		}
		checks++
	}
	t.Logf("VAULT_PEERCRED_W42_CHECKS=%d", checks)
}
