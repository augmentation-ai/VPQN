// Command linklab is a LAB stand-in for the link server (a host product's
// device pairing), just enough to prove "link device = network join":
// POST /pair {code} -> device token; POST /unlink; POST /net/enroll (linknet).
// Codes come from a file of "CODE account" lines, single use.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/augmentation-ai/vpqn/linknet"
)

type device struct{ account, id, name string }

func main() {
	listen := flag.String("listen", "127.0.0.1:18095", "listen address")
	codes := flag.String("codes", "", "file of 'CODE account' lines")
	enrollURL := flag.String("enroll-url", "http://127.0.0.1:18090", "vpqn-enroll")
	secretFile := flag.String("enroll-secret-file", "", "service secret")
	flag.Parse()
	sec, err := readSecretFile(*secretFile)
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	pending := map[string]string{}
	used := map[string]bool{}
	tokens := map[string]device{}
	loadCodes := func() error {
		b, err := readRegularNoFollow(*codes, 1<<20)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		for sc.Scan() {
			if p := strings.Fields(sc.Text()); len(p) == 2 && !used[p[0]] {
				pending[p[0]] = p[1]
			}
		}
		return sc.Err()
	}
	if err := loadCodes(); err != nil {
		log.Fatal(err)
	}
	client := &linknet.Client{URL: *enrollURL, Secret: sec}
	lookup := func(tok string) (linknet.Linked, bool) {
		mu.Lock()
		defer mu.Unlock()
		d, ok := tokens[tok]
		return linknet.Linked{Account: d.account, DeviceID: d.id, DeviceName: d.name}, ok
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /pair", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code   string `json:"code"`
			Device struct {
				Name string `json:"name"`
			} `json:"device"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "bad_request"})
			return
		}
		mu.Lock()
		acct, ok := pending[req.Code]
		if !ok && !used[req.Code] {
			_ = loadCodes()
			acct, ok = pending[req.Code]
		}
		if ok {
			delete(pending, req.Code)
			used[req.Code] = true
		}
		mu.Unlock()
		if !ok {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "bad_code"})
			return
		}
		idSuffix, err := rnd(8)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		tok, err := rnd(32)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		d := device{account: acct, id: "ph_" + idSuffix, name: req.Device.Name}
		mu.Lock()
		tokens[tok] = d
		mu.Unlock()
		log.Printf("pair: account=%s device=%s", acct, d.id)
		json.NewEncoder(w).Encode(map[string]any{"device_id": d.id, "token": tok, "account": acct, "poll_wait": 25})
	})
	mux.HandleFunc("POST /unlink", func(w http.ResponseWriter, r *http.Request) {
		tok, okTok := parseBearerToken(r.Header.Get("Authorization"))
		if !okTok {
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		d, ok := tokens[tok]
		delete(tokens, tok)
		mu.Unlock()
		if !ok {
			w.WriteHeader(401)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if err := client.OnUnlink(ctx, d.id); err != nil {
			log.Printf("unlink %s: network removal failed: %v", d.id, err)
		}
		log.Printf("unlink: device=%s", d.id)
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})
	mux.Handle("POST /net/enroll", linknet.Handler(lookup, client))
	log.Printf("linklab on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, mux))
}

func parseBearerToken(header string) (string, bool) {
	tok, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || tok == "" || len(tok) > 4096 {
		return "", false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] <= 0x20 || tok[i] >= 0x7f {
			return "", false
		}
	}
	return tok, true
}

func readSecretFile(path string) (string, error) {
	b, err := readRegularNoFollow(path, 4096)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", errors.New("linklab: secret file is empty")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "", errors.New("linklab: secret contains control character")
		}
	}
	return s, nil
}

func readRegularNoFollow(path string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("linklab: path is empty")
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return nil, errors.New("linklab: path contains control character")
		}
	}
	if maxBytes <= 0 {
		return nil, errors.New("linklab: maxBytes must be positive")
	}
	if maxBytes == math.MaxInt64 {
		maxBytes = math.MaxInt64 - 1
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("linklab: path must be a regular file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return nil, errors.New("linklab: hardlinked path refused")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, errors.New("linklab: file exceeds maximum allowed size")
	}
	return b, nil
}

func rnd(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("linklab: random length must be positive")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmtHex(b), nil
}

func fmtHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}
