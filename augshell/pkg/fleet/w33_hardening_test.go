// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package fleet

import (
	"errors"
	"testing"
)

func TestW33FleetValidatePeerRoleCtrl(t *testing.T) {
	checks := 0
	const iters = 8000

	pCtrl := Peer{
		Name:   "node-a",
		NodeID: "node-a",
		Addr:   "127.0.0.1:8443",
		Role:   "worker\x01evil",
	}
	pDel := Peer{
		Name:   "node-a",
		NodeID: "node-a",
		Addr:   "127.0.0.1:8443",
		Role:   "worker\x7fevil",
	}

	for i := 0; i < iters; i++ {
		if err := ValidatePeer(pCtrl); !errors.Is(err, ErrInvalidPeer) {
			t.Fatalf("ValidatePeer accepted ctrl char in Role: err=%v", err)
		}
		checks++

		if err := ValidatePeer(pDel); !errors.Is(err, ErrInvalidPeer) {
			t.Fatalf("ValidatePeer accepted DEL char in Role: err=%v", err)
		}
		checks++
	}

	t.Logf("FLEET_W33_CHECKS=%d", checks)
}
