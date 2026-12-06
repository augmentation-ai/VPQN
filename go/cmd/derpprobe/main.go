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
	"os"
	"strconv"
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

// probe returns the verdict line and exit code: 0 refused, 1 admitted, 2 unreachable or not a relay.
func probe(host string, port int, insecure bool) (string, int) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	// Positive control: the endpoint must answer the relay's own probe URL, so
	// a wrong port, a stopped relay or some other TLS server is never read
	// as "refused".
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure, ServerName: host}}}
	resp, err := hc.Get("https://" + addr + "/derp/probe")
	if err != nil {
		return fmt.Sprint("unreachable: no relay answered at ", addr, ": ", err), 2
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Sprint("unreachable: the server at ", addr, " is not a relay (probe URL answered ", resp.Status, ")"), 2
	}
	nm := netmon.NewStatic()
	region := &tailcfg.DERPRegion{RegionID: 900, RegionCode: "probe", Nodes: []*tailcfg.DERPNode{{
		Name: "900p", RegionID: 900, HostName: host, IPv4: host, DERPPort: port, InsecureForTests: insecure}}}
	c := derphttp.NewRegionClient(key.NewNode(), func(string, ...any) {}, nm, func() *tailcfg.DERPRegion { return region })
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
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
