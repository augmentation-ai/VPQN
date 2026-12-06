// Command vpqn-admit runs the relay admission cache next to derper:
//
//	derper ... -verify-client-url http://127.0.0.1:18096/ -verify-client-url-fail-open=false
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/augmentation-ai/vpqn/admit"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18096", "listen address (loopback)")
	upstream := flag.String("upstream", "", "coordination server verify URL, e.g. https://coord.example.com/verify")
	ttl := flag.Duration("ttl", 7*24*time.Hour, "remember admitted keys this long during an outage")
	state := flag.String("state", "admit-cache.json", "cache file (0600)")
	secretFile := flag.String("secret-file", "", "bearer secret for /v1/revoke")
	flag.Parse()
	if *upstream == "" {
		log.Fatal("-upstream is required (without it every answer would come from the outage cache)")
	}
	if !strings.HasPrefix(*listen, "127.0.0.1:") {
		log.Fatal("vpqn-admit listens on loopback only")
	}
	sec := ""
	if *secretFile != "" {
		b, err := os.ReadFile(*secretFile)
		if err != nil {
			log.Fatal(err)
		}
		sec = strings.TrimSpace(string(b))
	}
	c := &admit.Cache{Upstream: *upstream, TTL: *ttl, StatePath: *state, Secret: sec}
	if err := c.Load(); err != nil {
		log.Fatal(err)
	}
	log.Printf("vpqn-admit on %s -> %s (ttl %s)", *listen, *upstream, *ttl)
	log.Fatal(http.ListenAndServe(*listen, c))
}
