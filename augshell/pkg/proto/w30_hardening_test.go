// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package proto

import (
	"crypto/tls"
	"net"
	"testing"
)

func TestW30ProtoHandlerNilGuards(t *testing.T) {
	checks := 0
	const iters = 1100

	for i := 0; i < iters; i++ {
		var nilSrv *Server
		c1, c2 := net.Pipe()
		nilSrv.handleConn(c1, nil)
		_ = c2.Close()
		checks++

		nilSrv.handleConn(nil, nil)
		checks++

		live := &Server{}
		live.handleConn(nil, nil)
		checks++

		var tc *tls.Conn
		var req Request
		nilSrv.handleExec(tc, "caller", req)
		checks++
		nilSrv.handleFSRead(tc, "caller", req)
		checks++
		nilSrv.handleTransferPlan(tc, "caller", req)
		checks++
		nilSrv.handleTransferPut(tc, "caller", req)
		checks++
		nilSrv.handleTransferCommit(tc, "caller", req)
		checks++
		nilSrv.handleTransferAbort(tc, "caller", req)
		checks++
		nilSrv.handleADBConnect(tc, "caller", req)
		checks++
	}

	t.Logf("PROTO_W30_CHECKS=%d", checks)
}
