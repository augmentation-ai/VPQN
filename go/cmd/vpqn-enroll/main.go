// Command vpqn-enroll runs the enrolment service next to headscale.
// It listens on loopback only; trusted services reach it with a shared secret.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/augmentation-ai/vpqn/enroll"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18090", "listen address (loopback)")
	hsBin := flag.String("headscale-bin", "/usr/local/bin/headscale", "headscale binary")
	hsCfg := flag.String("headscale-config", "/etc/headscale/config.yaml", "headscale config")
	control := flag.String("control-url", "", "control URL handed to devices")
	secretFile := flag.String("secret-file", "", "service secret file (0600)")
	state := flag.String("state", "enroll-state.json", "device state file")
	admit := flag.String("admit-urls", "", "comma-separated relay admission caches to tell about removals")
	admitSecretFile := flag.String("admit-secret-file", "", "secret for the admission caches' revoke endpoint")
	flag.Parse()
	if !strings.HasPrefix(*listen, "127.0.0.1:") {
		log.Fatal("vpqn-enroll listens on loopback only")
	}
	sec := mustRead(*secretFile)
	s := &enroll.Server{HS: enroll.CLI{Bin: *hsBin, Config: *hsCfg}, ControlURL: *control, Secret: sec, StatePath: *state}
	if *admit != "" {
		asec := mustRead(*admitSecretFile)
		urls := strings.Split(*admit, ",")
		s.Revoke = func(ctx context.Context, keys []string) error {
			var first error
			for _, u := range urls {
				b, _ := json.Marshal(map[string][]string{"node_keys": keys})
				req, _ := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(u, "/")+"/v1/revoke", bytes.NewReader(b))
				req.Header.Set("Authorization", "Bearer "+asec)
				resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
				if err == nil {
					resp.Body.Close()
					if resp.StatusCode != 200 {
						err = fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
					}
				}
				if err != nil && first == nil {
					first = err
				}
			}
			return first
		}
	}
	if err := s.Load(); err != nil {
		log.Fatal(err)
	}
	log.Printf("vpqn-enroll on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, s))
}

func mustRead(p string) string {
	b, err := os.ReadFile(p)
	if err != nil || len(strings.TrimSpace(string(b))) < 16 {
		log.Fatalf("secret file %q missing or too short", p)
	}
	return strings.TrimSpace(string(b))
}
