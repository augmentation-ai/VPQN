<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Review: the blocked-CloseWrite limitation (AugShell Phase 5, r2)

Independent review of the blocked `CloseWrite` limitation.

## What the limitation is
`crypto/tls.Conn.CloseWrite` sends a close_notify alert and has a fixed 5 second write deadline inside the standard library; on a plain `net.TCPConn` it is `shutdown(SHUT_WR)`. On a `net.Pipe`, or on a TLS conn whose peer has stopped reading and whose send buffer is full, the call can block. In r1 `bridgeConns` called `CloseWrite` inline after the first copy ended, so one stalled peer froze the whole bridge and `Close` never ran.

## r2 behaviour (`pkg/adb.Bridge`, `halfClose`)
1. Two pumps copy a->b and b->a. When a pump's copy ends it calls `halfClose` on its destination: if the conn has `CloseWrite`, set a write deadline of `grace` (when supported) and run `CloseWrite` in its own goroutine, waiting at most `grace` for it. A conn without `CloseWrite` is skipped (no EOF is sent).
2. After the first pump finishes, `Bridge` gives the other pump at most `grace` (3 s, `DrainGrace`) to finish.
3. Then it closes both conns exactly once. Closing is what releases a `CloseWrite` or a copy that is still blocked. If a pump was still stuck, `Bridge` waits one more bounded `grace` for it, then returns anyway.
Worst case `Bridge` returns about `3 x grace` (9 s) after the first side ended; it never blocks forever.

## Residual limitation (accepted, documented)
- A conn type with no `CloseWrite` gets no EOF signal. The peer learns the stream ended only when `Bridge` closes both conns, after the drain grace. ADB streams end from the client side, so the cost is up to 3 s of added latency on teardown, not lost data in the normal case.
- Data still arriving after the grace is cut. That is the deliberate bound: the grace bounds the hang, not throughput. A peer that keeps trickling data keeps the stream open for at most one grace window after the first side ended (the window starts once, at the first half-close).
- A pump goroutine blocked in a read or write is released by `Close`; a `CloseWrite` goroutine exits when `Close` releases it. No goroutine holds a secret.
- Tests (`pkg/adb/bridge_test.go`, `pkg/proto/adb_bridge_test.go`): client closes first; drain after half-close; blocking `CloseWrite`; conn with no `CloseWrite`; daemon handler ends when the client closes and the local adb stays open. RED on r1: the blocking-`CloseWrite` test hangs (5 s test guard) and the daemon-handler test never ends (15 s `Server.Close` guard).

## r4 note: one close path and a bound that holds when Close blocks
r3 closed the endpoints from two places (the cancel watcher and the normal end) and its main flow waited for a pump without watching the context, so a `Close` that blocked (a TLS close_notify to a stalled peer) could keep `BridgeContext` from returning after cancellation. r4 has ONE flow: wait for the first pump or the context, give the second pump at most `grace` (not when the context ended), call `closeAll` once (both `Close` calls in parallel, each bounded by `grace` through a write deadline and its own goroutine), then wait at most `grace` per remaining pump. Each endpoint is closed exactly once. Worst case after cancellation or a stall: about `3 x grace`, even when an endpoint's `Close` never returns (the stuck goroutine is left behind, holding no secret). Tests: `TestBridgeContextReturnsWithinTheBoundWhenCloseBlocks`, `TestBridgeClosesEachEndpointExactlyOnce`.
