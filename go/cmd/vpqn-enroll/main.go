// Command vpqn-enroll runs the enrolment service next to headscale.
// It listens on loopback only; trusted services reach it with a shared secret.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/augmentation-ai/vpqn/enroll"
)

func revokeKeys(ctx context.Context, urls []string, secret string, keys []string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if secret == "" || strings.TrimSpace(secret) != secret {
		return errors.New("revoke secret is empty or has outer whitespace")
	}
	for i := 0; i < len(secret); i++ {
		if secret[i] < 0x20 || secret[i] == 0x7f {
			return errors.New("revoke secret contains control character")
		}
	}
	for _, k := range keys {
		for i := 0; i < len(k); i++ {
			if k[i] < 0x20 || k[i] == 0x7f {
				return errors.New("revoke key contains control character")
			}
		}
	}
	b, err := json.Marshal(map[string][]string{"node_keys": keys})
	if err != nil {
		return err
	}
	var first error
	for _, u := range urls {
		hasCtrl := false
		for i := 0; i < len(u); i++ {
			if u[i] < 0x20 || u[i] == 0x7f {
				hasCtrl = true
				break
			}
		}
		if hasCtrl {
			if first == nil {
				first = fmt.Errorf("admit URL contains control character")
			}
			continue
		}
		if u == "" || strings.TrimSpace(u) != u || (!strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://")) {
			if first == nil {
				first = fmt.Errorf("invalid admit URL %q", u)
			}
			continue
		}
		parsedU, perr := url.Parse(u)
		if perr != nil || parsedU.Host == "" || parsedU.User != nil || parsedU.RawQuery != "" || parsedU.Fragment != "" {
			if first == nil {
				first = fmt.Errorf("invalid admit URL %q", u)
			}
			continue
		}
		req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(u, "/")+"/v1/revoke", bytes.NewReader(b))
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		req.Header.Set("Authorization", "Bearer "+secret)
		hc := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := hc.Do(req)
		if err == nil {
			if resp == nil {
				err = fmt.Errorf("%s: empty response", u)
			} else {
				if resp.Body != nil {
					resp.Body.Close()
				}
				if resp.StatusCode != 200 {
					err = fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
				}
			}
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

func validateLoopbackListen(addr string) error {
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return errors.New("listen address contains control character")
		}
	}
	if strings.TrimSpace(addr) != addr || addr == "" {
		return errors.New("listen address is empty or has outer whitespace")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host != "127.0.0.1" {
		return fmt.Errorf("vpqn-enroll listens on 127.0.0.1 only, got %q", host)
	}
	if portStr == "" {
		return fmt.Errorf("invalid port %q", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return fmt.Errorf("invalid port %q", portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	return nil
}

func readSecretFile(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", errors.New("secret file path is empty")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return "", errors.New("secret file path contains control character")
		}
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("secret file must be a regular file")
	}
	if perm := fi.Mode().Perm(); perm != 0o600 && perm != 0o400 {
		return "", errors.New("secret file must have mode 0600 or 0400")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		return "", errors.New("secret file must not be hardlinked")
	}
	const maxSecretBytes = 16 << 10
	b, err := io.ReadAll(io.LimitReader(f, maxSecretBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxSecretBytes {
		return "", fmt.Errorf("secret file %q exceeds %d bytes", p, maxSecretBytes)
	}
	s := strings.TrimSpace(string(b))
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", fmt.Errorf("secret file %q must be a single line without NUL", p)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "", fmt.Errorf("secret file %q value contains control character", p)
		}
	}
	if len(s) < 16 {
		return "", fmt.Errorf("secret file %q too short", p)
	}
	return s, nil
}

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
	if err := validateLoopbackListen(*listen); err != nil {
		log.Fatal(err)
	}
	sec := mustRead(*secretFile)
	s := &enroll.Server{HS: enroll.CLI{Bin: *hsBin, Config: *hsCfg}, ControlURL: *control, Secret: sec, StatePath: *state}
	if *admit != "" {
		asec := mustRead(*admitSecretFile)
		urls := strings.Split(*admit, ",")
		s.Revoke = func(ctx context.Context, keys []string) error {
			return revokeKeys(ctx, urls, asec, keys)
		}
	}
	if err := s.Load(); err != nil {
		log.Fatal(err)
	}
	log.Printf("vpqn-enroll on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, s))
}

func mustRead(p string) string {
	s, err := readSecretFile(p)
	if err != nil {
		log.Fatalf("secret file %q: %v", p, err)
	}
	return s
}
