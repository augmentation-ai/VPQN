package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDialWithIPv4FallbackFromTCP6(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Asking for tcp6 against an IPv4-only listener must fall back cleanly to tcp4.
	c, err := dialWithIPv4Fallback(ctx, "tcp6", ln.Addr().String())
	if err != nil {
		t.Fatalf("dialWithIPv4Fallback(tcp6 -> tcp4) failed: %v", err)
	}
	c.Close()
}

func TestBuildProbeNodeIPAndHostname(t *testing.T) {
	ctx := context.Background()

	n4 := buildProbeNode(ctx, "127.0.0.1", 13340, true)
	if n4.HostName != "127.0.0.1" || n4.IPv4 != "127.0.0.1" || n4.IPv6 != "none" {
		t.Fatalf("unexpected IPv4 node: %+v", n4)
	}

	n6 := buildProbeNode(ctx, "::1", 13340, true)
	if n6.HostName != "::1" || n6.IPv4 != "none" || n6.IPv6 != "::1" {
		t.Fatalf("unexpected IPv6 node: %+v", n6)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	nh := buildProbeNode(ctx, "localhost", port, true)
	if nh.HostName != "localhost" {
		t.Fatalf("HostName SNI must be preserved, got %q", nh.HostName)
	}
	if nh.IPv4 != "127.0.0.1" {
		t.Fatalf("expected resolved IPv4 127.0.0.1 for localhost, got %q", nh.IPv4)
	}
	if nh.IPv6 != "none" {
		t.Fatalf("expected IPv6=none when tcp6 listener is absent, got %q", nh.IPv6)
	}
}

func TestProbeNonRelayTLSReturnsUnreachable(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	msg, code := probe(u.Hostname(), port, true)
	if code != 2 || !strings.HasPrefix(msg, "unreachable:") {
		t.Fatalf("expected unreachable (code 2), got code=%d msg=%q", code, msg)
	}
}
