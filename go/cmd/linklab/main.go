// Command linklab is a LAB stand-in for the link server (a host product's
// device pairing), just enough to prove "link device = network join":
// POST /pair {code} -> device token; POST /unlink; POST /net/enroll (linknet).
// Codes come from a file of "CODE account" lines, single use.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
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
	sec, err := os.ReadFile(*secretFile)
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	pending := map[string]string{}
	used := map[string]bool{}
	tokens := map[string]device{}
	loadCodes := func() error {
		f, err := os.Open(*codes)
		if err != nil {
			return err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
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
	client := &linknet.Client{URL: *enrollURL, Secret: strings.TrimSpace(string(sec))}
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
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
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
		d := device{account: acct, id: "ph_" + rnd(8), name: req.Device.Name}
		tok := rnd(32)
		mu.Lock()
		tokens[tok] = d
		mu.Unlock()
		log.Printf("pair: account=%s device=%s", acct, d.id)
		json.NewEncoder(w).Encode(map[string]any{"device_id": d.id, "token": tok, "account": acct, "poll_wait": 25})
	})
	mux.HandleFunc("POST /unlink", func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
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

func rnd(n int) string { b := make([]byte, n); rand.Read(b); return hex.EncodeToString(b) }
