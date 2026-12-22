// Command vpqn-admit runs the relay admission cache next to derper:
//
//	derper ... -verify-client-url http://127.0.0.1:18096/ -verify-client-url-fail-open=false
package main

import (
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

	"github.com/augmentation-ai/vpqn/admit"
)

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
		return fmt.Errorf("vpqn-admit listens on 127.0.0.1 only, got %q", host)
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

func readSecretFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("secret file path is empty")
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return "", errors.New("secret file path contains control character")
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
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
	if p := fi.Mode().Perm(); p != 0o600 && p != 0o400 {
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
		return "", fmt.Errorf("secret file exceeds %d bytes", maxSecretBytes)
	}
	s := strings.TrimSpace(string(b))
	if s == "" || strings.ContainsAny(s, "\r\n\x00") {
		return "", errors.New("secret file must be a single non-empty line without NUL")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "", errors.New("secret file value contains control character")
		}
	}
	return s, nil
}

func validateUpstreamURL(raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return errors.New("upstream URL is empty or has outer whitespace")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return errors.New("upstream URL contains control character")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid upstream URL %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("invalid upstream URL scheme %q", u.Scheme)
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("upstream URL %q must not contain userinfo or fragment", raw)
	}
	return nil
}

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
	if err := validateUpstreamURL(*upstream); err != nil {
		log.Fatal(err)
	}
	if err := validateLoopbackListen(*listen); err != nil {
		log.Fatal(err)
	}
	sec := ""
	if *secretFile != "" {
		var err error
		sec, err = readSecretFile(*secretFile)
		if err != nil {
			log.Fatal(err)
		}
	}
	c := &admit.Cache{Upstream: *upstream, TTL: *ttl, StatePath: *state, Secret: sec}
	if err := c.Load(); err != nil {
		log.Fatal(err)
	}
	log.Printf("vpqn-admit on %s -> %s (ttl %s)", *listen, *upstream, *ttl)
	log.Fatal(http.ListenAndServe(*listen, c))
}
