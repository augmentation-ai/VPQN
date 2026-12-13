// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

//go:build !linux

package vault

import (
	"errors"
	"net"
)

// peerUID is unavailable here, so AF_UNIX vault mode fails closed on this platform.
func peerUID(net.Conn) (int, error) {
	return 0, errors.New("vault: peer credentials are not available on this platform")
}
