// Command derpprobe connects to a relay with a brand-new node key that the
// coordination server has never seen, and reports whether the relay admits it.
// A correctly configured vpqn relay must refuse. It first proves the relay
// is there and is a relay (its /derp/probe URL answers 200), so a wrong port,
// a stopped relay or another TLS server prints "unreachable" and exits 2,
// never a false "refused".
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"tailscale.com/derp/derphttp"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func main() {
	host := flag.String("host", "127.0.0.1", "relay host")
	port := flag.Int("port", 13340, "relay port")
	insecure := flag.Bool("insecure", true, "skip TLS verification (lab relay with self-signed cert)")
	flag.Parse()
	msg, code := probe(*host, *port, *insecure)
	fmt.Println(msg)
	os.Exit(code)
}

type preferIPv4 struct{}

func (preferIPv4) PreferIPv6() bool { return false }

// dialWithIPv4Fallback dials addr with the requested network, falling back to
// tcp4 if an IPv6 or dual-stack tcp dial fails (for example in IPv4-only
// sandboxes where tcp6 is unreachable or AAAA returns NXDOMAIN).
func dialWithIPv4Fallback(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr == "" || strings.TrimSpace(addr) != addr {
		return nil, fmt.Errorf("invalid dial address %q", addr)
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] >= 0x7f {
			return nil, fmt.Errorf("invalid dial address %q", addr)
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, network, addr)
	if err == nil {
		return conn, nil
	}
	if network == "tcp" || network == "tcp6" {
		if c4, err4 := d.DialContext(ctx, "tcp4", addr); err4 == nil {
			return c4, nil
		}
	}
	return nil, err
}

// buildProbeNode constructs a DERPNode for host:port with resolved IP literals
// while preserving HostName for TLS SNI. When host is a DNS name and tcp6 is
// unreachable or unavailable, IPv6 is set to "none" so derphttp dials IPv4
// cleanly instead of failing on tcp6 before the admission handshake.
func buildProbeNode(ctx context.Context, host string, port int, insecure bool) *tailcfg.DERPNode {
	node := &tailcfg.DERPNode{
		Name:             "900p",
		RegionID:         900,
		HostName:         host,
		DERPPort:         port,
		InsecureForTests: insecure,
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			node.IPv4 = ip.String()
			node.IPv6 = "none"
		} else {
			node.IPv4 = "none"
			node.IPv6 = ip.String()
		}
		return node
	}
	if ctx == nil {
		ctx = context.Background()
	}
	resCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var v4, v6 string
	if ips, err := net.DefaultResolver.LookupNetIP(resCtx, "ip4", host); err == nil && len(ips) > 0 {
		v4 = ips[0].Unmap().String()
	}
	if ips, err := net.DefaultResolver.LookupNetIP(resCtx, "ip6", host); err == nil && len(ips) > 0 {
		cand := ips[0].Unmap().String()
		d := &net.Dialer{Timeout: 1500 * time.Millisecond}
		if c, derr := d.DialContext(resCtx, "tcp6", net.JoinHostPort(cand, strconv.Itoa(port))); derr == nil {
			c.Close()
			v6 = cand
		}
	}
	if v4 != "" {
		node.IPv4 = v4
	} else if v6 != "" {
		node.IPv4 = "none"
	}
	if v6 != "" {
		node.IPv6 = v6
	} else if v4 != "" {
		node.IPv6 = "none"
	}
	return node
}

func probeTLSConfig(insecure bool, host string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: insecure,
		ServerName:         host,
	}
}

func probeHTTPClient(insecure bool, host string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext:     dialWithIPv4Fallback,
			TLSClientConfig: probeTLSConfig(insecure, host),
		},
	}
}

// probe returns the verdict line and exit code: 0 refused, 1 admitted, 2 unreachable or not a relay.
func probe(host string, port int, insecure bool) (string, int) {
	if host == "" || len(host) > 255 || strings.TrimSpace(host) != host || port <= 0 || port > 65535 || strings.ContainsAny(host, "/\\?#@% \t\r\n") {
		return fmt.Sprintf("invalid target %q:%d", host, port), 2
	}
	if strings.ContainsRune(host, ':') {
		if _, err := netip.ParseAddr(host); err != nil {
			return fmt.Sprintf("invalid target %q:%d", host, port), 2
		}
	}
	for i := 0; i < len(host); i++ {
		if host[i] < 0x20 || host[i] >= 0x7f {
			return fmt.Sprintf("invalid target %q:%d", host, port), 2
		}
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	// Positive control: the endpoint must answer the relay's own probe URL, so
	// a wrong port, a stopped relay or some other TLS server is never read
	// as "refused".
	hc := probeHTTPClient(insecure, host)
	resp, err := hc.Get("https://" + addr + "/derp/probe")
	if err != nil {
		return fmt.Sprint("unreachable: no relay answered at ", addr, ": ", err), 2
	}
	if resp == nil {
		return fmt.Sprint("unreachable: empty response from ", addr), 2
	}
	if resp.Body != nil {
		resp.Body.Close()
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Sprint("unreachable: the server at ", addr, " is not a relay (probe URL answered ", resp.Status, ")"), 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	nm := netmon.NewStatic()
	node := buildProbeNode(ctx, host, port, insecure)
	region := &tailcfg.DERPRegion{RegionID: 900, RegionCode: "probe", Nodes: []*tailcfg.DERPNode{node}}
	c := derphttp.NewRegionClient(key.NewNode(), func(string, ...any) {}, nm, func() *tailcfg.DERPRegion { return region })
	if node.IPv4 != "" && node.IPv4 != "none" && node.IPv6 == "none" {
		c.SetAddressFamilySelector(preferIPv4{})
	}
	defer c.Close()
	if err := c.Connect(ctx); err != nil {
		return fmt.Sprint("refused: ", err), 0
	}
	done := make(chan error, 1)
	go func() { // keep reading: an admitted client gets frames (server info, keep-alives), a refused one gets an error
		for {
			if _, err := c.Recv(); err != nil {
				done <- err
				return
			}
		}
	}()
	select {
	case err := <-done:
		return fmt.Sprint("refused: ", err), 0
	case <-time.After(5 * time.Second):
		return "ADMITTED: the relay accepted an unknown node key", 1
	}
}
