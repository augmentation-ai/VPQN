// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Augmentation AI. Licensed under the GNU AGPL v3.0 or later.

package vault

import (
	"bytes"
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// r5 limits (documented: 8 KiB of headers, 16 KiB of body) plus 1 KiB of slack. The RED run on r4 reads megabytes.
const (
	r5HeaderCeiling = 8<<10 + 1<<10
	r5BodyCeiling   = 8<<10 + 16<<10 + 1<<10
)

// An https:// broker URL promises TLS that the plain-HTTP broker cannot give, and the hello would travel in clear
// text before any certificate could be checked. It is refused at construction: no connection, zero bytes.
func TestHTTPSBrokerURLIsRefusedAtConstruction(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		ln, err := net.Listen("tcp", host+":0")
		if err != nil {
			t.Logf("skip %s: %v", host, err)
			continue
		}
		var conns, nbytes atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				conns.Add(1)
				go func(c net.Conn) {
					defer c.Close()
					buf := make([]byte, 4096)
					_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
					n, _ := c.Read(buf)
					nbytes.Add(int32(n))
				}(c)
			}
		}()
		u := "https://" + ln.Addr().String()
		cl, err := NewLoopbackClient(u, tokCarol)
		if err == nil {
			// RED shape on r4: the client is built; using it sends the hello in clear text to a "TLS" address.
			_, _ = cl.FetchCAInfo(context.Background())
			t.Errorf("%s: https broker URL accepted at construction", u)
		}
		time.Sleep(150 * time.Millisecond)
		if conns.Load() != 0 || nbytes.Load() != 0 {
			t.Errorf("%s: %d connection(s) and %d byte(s) reached the address of a refused https URL", u, conns.Load(), nbytes.Load())
		}
		_ = ln.Close()
	}
}

// hostile answers the hello over c: it reads the request, checks no credential is in it, then streams the response
// produced by write until the client hangs up. It reports how many bytes the client consumed.
func hostileHello(t *testing.T, c net.Conn, write func(net.Conn) int) (consumed int) {
	t.Helper()
	req := make([]byte, 0, 2048)
	buf := make([]byte, 512)
	for !bytes.Contains(req, []byte("\r\n\r\n")) {
		n, err := c.Read(buf)
		req = append(req, buf[:n]...)
		if err != nil {
			return 0
		}
	}
	low := strings.ToLower(string(req))
	if strings.Contains(low, "authorization") || strings.Contains(string(req), tokCarol) {
		t.Errorf("the hello request carried a credential: %q", req)
	}
	return write(c)
}

func TestOversizedHelloResponsesAreBoundedAndSendNoBearer(t *testing.T) {
	cases := map[string]struct {
		ceiling int
		write   func(net.Conn) int
	}{
		"endless small headers": {r5HeaderCeiling, func(c net.Conn) int {
			n, _ := c.Write([]byte("HTTP/1.1 200 OK\r\n"))
			tot := n
			line := []byte("X-Pad: " + strings.Repeat("a", 64) + "\r\n")
			for {
				n, err := c.Write(line)
				tot += n
				if err != nil {
					return tot
				}
			}
		}},
		"one endless header line": {r5HeaderCeiling, func(c net.Conn) int {
			n, _ := c.Write([]byte("HTTP/1.1 200 OK\r\nX-Pad: "))
			tot := n
			chunk := []byte(strings.Repeat("b", 1024))
			for {
				n, err := c.Write(chunk)
				tot += n
				if err != nil {
					return tot
				}
			}
		}},
		"endless body": {r5BodyCeiling, func(c net.Conn) int {
			n, _ := c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n"))
			tot := n
			chunk := []byte(strings.Repeat("c", 1024))
			for {
				n, err := c.Write(chunk)
				tot += n
				if err != nil {
					return tot
				}
			}
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cc, sc := net.Pipe() // synchronous: every byte the server writes was read by the client
			cl := &Client{bearerToken: tokCarol}
			var wg sync.WaitGroup
			var consumed int
			wg.Add(1)
			go func() {
				defer wg.Done()
				consumed = hostileHello(t, sc, tc.write)
				_ = sc.Close()
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			err := cl.helloOnConn(ctx, cc)
			_ = cc.Close()
			wg.Wait()
			if err == nil {
				t.Fatal("a hostile hello answer was accepted")
			}
			if consumed > tc.ceiling {
				t.Fatalf("the client read %d bytes of an unauthenticated answer (ceiling %d)", consumed, tc.ceiling)
			}
		})
	}
}

// Through a real loopback client: endless headers must end the request quickly and nothing with a credential in it
// may be sent.
func TestEndlessHeadersFromALoopbackBrokerEndQuicklyWithNoBearer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var seen bytes.Buffer
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				n, _ := c.Read(buf)
				mu.Lock()
				seen.Write(buf[:n])
				mu.Unlock()
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n"))
				line := []byte("X-Pad: " + strings.Repeat("a", 64) + "\r\n")
				for {
					if _, err := c.Write(line); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	cl, err := NewLoopbackClient("http://"+ln.Addr().String(), tokCarol)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := cl.FetchCAInfo(context.Background()); err == nil {
		t.Fatal("a broker streaming endless headers was accepted")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("endless headers took %v to refuse", d)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	noBearer(t, "endless-header broker", seen.String())
}
