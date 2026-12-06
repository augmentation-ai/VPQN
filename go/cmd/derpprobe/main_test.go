package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// A TLS server that is not a relay, and a closed port, are "unreachable"
// (exit 2), never "refused" (found: a 404 server passed as a refusing relay).
func TestProbeNeedsARelay(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	h, p, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(p)
	if msg, code := probe(h, port, true); code != 2 || !strings.HasPrefix(msg, "unreachable") {
		t.Errorf("non-relay TLS server: %q exit %d", msg, code)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	free := l.Addr().(*net.TCPAddr).Port
	l.Close()
	if msg, code := probe("127.0.0.1", free, true); code != 2 || !strings.HasPrefix(msg, "unreachable") {
		t.Errorf("closed port: %q exit %d", msg, code)
	}
}
