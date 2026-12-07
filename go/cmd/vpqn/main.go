// Command vpqn runs an vpqn network node (the same code the apps
// embed) and talks to a running node's local API.
//
//	vpqn up      --dir D --control URL [--authkey-file F] --hostname H [--tags tag:app] [--pq require|prefer]
//	vpqn link    --dir D --link-base URL --code CODE --hostname H   (pair, then join: link = network)
//	vpqn unlink  --dir D
//	vpqn devices --dir D [--probe]
//	vpqn doctor  --dir D
//	vpqn fetch   --dir D http://device:port/path
//	vpqn pqcheck --dir D host:port
//	vpqn health  --dir D                       (connection health, for the badge)
//	vpqn status  --dir D                       (live one-line VPQN status pill)
//	vpqn heal    --dir D [reason]              (rebind + re-probe; apps call it on network change or wake)
//	vpqn exit-nodes --dir D                    (exit nodes on offer; using one is off by default)
//	vpqn exit-node  --dir D [NAME|ID]          (route internet traffic through it; no argument = off)
//	vpqn proxy   --dir D                       (start a loopback SOCKS5 proxy over the network)
//	vpqn verify-log FILE
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/augmentation-ai/vpqn/vpqn"
)

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr, 2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		usage(os.Stdout, 0)
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	dir := fs.String("dir", "", "state directory")
	control := fs.String("control", "", "coordination server URL")
	keyFile := fs.String("authkey-file", "", "file holding a pre-auth key (never pass keys on the command line)")
	host := fs.String("hostname", "", "device name")
	tags := fs.String("tags", "", "comma-separated tags")
	pq := fs.String("pq", "require", "require or prefer")
	api := fs.String("api", "127.0.0.1:0", "local API address (loopback)")
	probe := fs.Bool("probe", false, "probe each device's path")
	verbose := fs.Bool("v", false, "verbose network logs")
	linkBase := fs.String("link-base", "", "link server base URL (link; requires https://)")
	allowInsecureLoopback := fs.Bool("allow-insecure-loopback", false, "allow http:// link-base on loopback only (local lab testing)")
	code := fs.String("code", "", "link code from your link server")
	fs.Parse(args)
	switch cmd {
	case "link":
		if err := pair(*dir, *linkBase, *code, *host, *allowInsecureLoopback); err != nil {
			log.Fatal("link failed: ", err)
		}
		log.Printf("vpqn: %s is linked; joining the network", *host)
		fallthrough
	case "up":
		mode := vpqn.PQRequire
		if *pq == "prefer" {
			mode = vpqn.PQPrefer
		}
		var key string
		if *keyFile != "" {
			b, err := os.ReadFile(*keyFile)
			if err != nil {
				log.Fatal(err)
			}
			key = strings.TrimSpace(string(b))
		}
		c := vpqn.Config{Dir: *dir, ControlURL: *control, AuthKey: key, Hostname: *host, PQMode: mode, APIAddr: *api}
		if l, err := readLink(*dir); err == nil && key == "" {
			c.Enroll = func(ctx context.Context) (string, string, error) { return enrollFromLink(ctx, l) }
		}
		if *tags != "" {
			c.Tags = strings.Split(*tags, ",")
		}
		if *verbose {
			c.Logf = log.Printf
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		n, err := vpqn.Start(ctx, c)
		if err != nil {
			log.Fatal(err)
		}
		os.WriteFile(filepath.Join(*dir, "api.addr"), []byte(n.APIAddr()+"\n"), 0o600)
		log.Printf("vpqn: %s is on the network; local API %s; PQ pin %s", *host, n.APIAddr(), n.CertFingerprint())
		select {
		case <-ctx.Done():
			n.Close()
		case <-n.Left:
			log.Printf("vpqn: left the network (unlinked)")
		case <-n.LoggedOut:
			os.Remove(filepath.Join(*dir, "api.addr"))
			log.Fatal(vpqn.ErrLoggedOut)
		}
		os.Remove(filepath.Join(*dir, "api.addr"))
	case "unlink":
		if err := runUnlink(*dir, os.Stdout); err != nil {
			log.Fatal(err)
		}
	case "devices":
		q := ""
		if *probe {
			q = "?probe=1"
		}
		call(*dir, "GET", "/v1/devices"+q, "")
	case "doctor":
		call(*dir, "GET", "/v1/doctor", "")
	case "events":
		call(*dir, "GET", "/v1/events", "")
	case "fetch":
		call(*dir, "POST", "/v1/fetch", fs.Arg(0))
	case "pqcheck":
		call(*dir, "POST", "/v1/pqcheck", fs.Arg(0))
	case "health":
		call(*dir, "GET", "/v1/health", "")
	case "status":
		if err := runStatus(*dir, os.Stdout); err != nil {
			log.Fatal(err)
		}
	case "heal":
		call(*dir, "POST", "/v1/heal", strings.Join(fs.Args(), " "))
	case "exit-nodes":
		call(*dir, "GET", "/v1/exit-nodes", "")
	case "exit-node":
		call(*dir, "POST", "/v1/exit-node", fs.Arg(0))
	case "proxy":
		call(*dir, "POST", "/v1/proxy", "")
	case "verify-log":
		n, err := vpqn.VerifyLog(fs.Arg(0))
		if err != nil {
			fmt.Printf("TAMPERED after %d events: %v\n", n, err)
			os.Exit(1)
		}
		fmt.Printf("intact: %d events, hash chain verified\n", n)
	default:
		usage(os.Stderr, 2)
	}
}

// forgetState is vpqn.ForgetState; tests replace it to simulate a failed wipe.
var forgetState = vpqn.ForgetState

func runUnlink(dir string, out io.Writer) error {
	if dir == "" || !filepath.IsAbs(dir) {
		return fmt.Errorf("unlink: dir must be an absolute path")
	}
	lp := filepath.Join(dir, "link.json")
	l, err := readLink(dir)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist):
		// No link record: never linked, already unlinked, revoked remotely with
		// the receipt lost, or the record deleted as the retry advice says.
		// There is no credential to revoke (none is ever sent), but the local
		// wipe still runs to completion: it is idempotent, so this path is
		// always safe to repeat and never stops at "not linked".
		if err := finishLocal(dir, out); err != nil {
			return fmt.Errorf("unlink: not linked (no link record), and the local wipe failed; run unlink again to finish it: %w", err)
		}
		_, err := fmt.Fprintln(out, "not linked (no link record, nothing to revoke); local network state wiped")
		return err
	default:
		// Unreadable record: its credential cannot be trusted or sent, and
		// nothing is wiped behind it. The retry advice leads to the path above.
		return fmt.Errorf("unlink: link record unreadable (%v); delete %s and run unlink again to finish the local wipe", err, lp)
	}
	if !l.Revoked {
		if _, err := validateLinkBase(l.Base, true); err != nil {
			return fmt.Errorf("unlink: %w", err)
		}
		// Any non-200 (a 401 included) is an error: it does not prove this
		// device was revoked, so nothing local is touched or rewritten.
		if _, err := post(context.Background(), l.Base+"/unlink", l.Token, nil); err != nil {
			return fmt.Errorf("unlink: %w", err)
		}
		l.Revoked = true
		if err := writeLink(dir, l); err != nil {
			// The device is revoked remotely but the receipt cannot be saved. The
			// credential must never be sent again (it would only get a 401, which
			// is not an answer), so take it off disk. If even that fails, stop
			// here: a retry would reuse it, and the user is told to remove it.
			// Without the record, a retry takes the no-record path above, which
			// still finishes the local wipe.
			if rerr := os.Remove(lp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
				return fmt.Errorf("unlink: this device is revoked, but the local record could not be updated (%v) or removed (%v); delete %s and run unlink again to finish the local wipe", err, rerr, lp)
			}
		}
	}
	if err := finishLocal(dir, out); err != nil {
		return fmt.Errorf("%w (this device is revoked; run unlink again to finish the local wipe)", err)
	}
	_, err = fmt.Fprintln(out, "unlinked; this device left the network")
	return err
}

// finishLocal is the whole local cleanup: end and wipe the node, then remove
// the link record and any half-written receipt (link.json.tmp may hold the
// credential). Every step tolerates "already gone", so it can run any number
// of times, with or without a link record.
func finishLocal(dir string, out io.Writer) error {
	if err := wipeLocal(dir, out); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, "link.json")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("unlink: remove link record: %w", err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "link.json.tmp")); err != nil {
		return fmt.Errorf("unlink: remove partial link record: %w", err)
	}
	return nil
}

// wipeLocal ends the local node: through its API when its owner is live, or
// directly when the owner is gone (no api.addr, or one proven stale).
func wipeLocal(dir string, out io.Writer) error {
	_, statErr := os.Stat(filepath.Join(dir, "api.addr"))
	switch {
	case statErr == nil:
		if apiAddrStale(dir) {
			if err := os.Remove(filepath.Join(dir, "api.addr")); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("unlink: remove stale api.addr: %w", err)
			}
			if err := forgetState(dir); err != nil {
				return fmt.Errorf("unlink: %w", err)
			}
		} else if err := doCall(dir, "POST", "/v1/leave", "", out); err != nil {
			return fmt.Errorf("unlink: %w", err)
		}
	case errors.Is(statErr, fs.ErrNotExist):
		if err := forgetState(dir); err != nil {
			return fmt.Errorf("unlink: %w", err)
		}
	default:
		return fmt.Errorf("unlink: %w", statErr)
	}
	return nil
}

// apiAddrStale is true only on proof that nobody owns api.addr any more: the
// address is readable and a connection to it is actively refused. A live
// listener, a timeout or any other error is not proof, so the normal leave
// call (and its error) stands.
func apiAddrStale(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "api.addr"))
	if err != nil {
		return false
	}
	c, err := net.DialTimeout("tcp", strings.TrimSpace(string(b)), 2*time.Second)
	if err == nil {
		c.Close()
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

func call(dir, method, path, body string) {
	if err := doCall(dir, method, path, body, os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func doCall(dir, method, path, body string, out io.Writer) error {
	addr, err := os.ReadFile(filepath.Join(dir, "api.addr"))
	if err != nil {
		return fmt.Errorf("no running node in %s: %w", dir, err)
	}
	tok, err := os.ReadFile(filepath.Join(dir, "api.token"))
	if err != nil {
		return err
	}
	req, err := http.NewRequest(method, "http://"+strings.TrimSpace(string(addr))+path, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if _, err := out.Write(data); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

type link struct {
	Base     string `json:"base"`
	DeviceID string `json:"device_id"`
	Token    string `json:"token"`
	Revoked  bool   `json:"revoked,omitempty"`
}

func writeLink(dir string, l link) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	p := filepath.Join(dir, "link.json")
	f, err := os.OpenFile(p+".tmp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	serr := f.Sync()
	if err := errors.Join(werr, serr, f.Close()); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

func readLink(dir string) (link, error) {
	var l link
	b, err := os.ReadFile(filepath.Join(dir, "link.json"))
	if err == nil {
		err = json.Unmarshal(b, &l)
	}
	return l, err
}

func post(ctx context.Context, url, token string, body any) ([]byte, error) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return out, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != 200 {
		return out, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// validateLinkBase requires https:// for pairing/enrollment URLs so one-time
// codes, device tokens, and join keys never travel in cleartext. Plain http://
// is accepted only when allowInsecureLoopback is true AND the host is loopback.
func validateLinkBase(raw string, allowInsecureLoopback bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid --link-base URL %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return strings.TrimRight(u.String(), "/"), nil
	case "http":
		h := strings.ToLower(u.Hostname())
		isLoopback := h == "localhost"
		if !isLoopback {
			if ip, err := netip.ParseAddr(h); err == nil && ip.Unmap().IsLoopback() {
				isLoopback = true
			}
		}
		if allowInsecureLoopback && isLoopback {
			return strings.TrimRight(u.String(), "/"), nil
		}
		if isLoopback {
			return "", fmt.Errorf("--link-base %q uses http://; pass https:// (or --allow-insecure-loopback for local lab testing)", raw)
		}
		return "", fmt.Errorf("--link-base %q must use https:// (cleartext http:// is refused for non-loopback hosts)", raw)
	default:
		return "", fmt.Errorf("--link-base %q must use https://", raw)
	}
}

// pair runs the link step (a one-time code from the link server) and saves the device token.
func pair(dir, base, code, name string, allowInsecureLoopback bool) error {
	if base == "" || code == "" {
		return fmt.Errorf("--link-base and --code are required")
	}
	cleanBase, err := validateLinkBase(base, allowInsecureLoopback)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	code = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	out, err := post(context.Background(), cleanBase+"/pair", "", map[string]any{"code": code, "device": map[string]string{"name": name}})
	if err != nil {
		return err
	}
	var r struct {
		DeviceID string `json:"device_id"`
		Token    string `json:"token"`
	}
	if err := json.Unmarshal(out, &r); err != nil || r.Token == "" {
		return fmt.Errorf("bad pair response")
	}
	return writeLink(dir, link{Base: cleanBase, DeviceID: r.DeviceID, Token: r.Token})
}

// enrollFromLink trades the device token for a single-use network key.
func enrollFromLink(ctx context.Context, l link) (string, string, error) {
	cleanBase, err := validateLinkBase(l.Base, true)
	if err != nil {
		return "", "", err
	}
	out, err := post(ctx, cleanBase+"/net/enroll", l.Token, map[string]string{"device_id": l.DeviceID})
	if err != nil {
		return "", "", err
	}
	var r struct {
		ControlURL string `json:"control_url"`
		Key        string `json:"key"`
	}
	if err := json.Unmarshal(out, &r); err != nil || r.Key == "" {
		return "", "", fmt.Errorf("bad enroll response")
	}
	return r.ControlURL, r.Key, nil
}

func runStatus(dir string, out io.Writer) error {
	var buf bytes.Buffer
	if err := doCall(dir, "GET", "/v1/health", "", &buf); err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			_, werr := fmt.Fprintln(out, "VPQN · Disconnected")
			return werr
		}
		return err
	}
	var h vpqn.Health
	if err := json.Unmarshal(buf.Bytes(), &h); err != nil {
		return fmt.Errorf("status: decode health: %w", err)
	}
	pill := h.StatusPill
	if pill == "" {
		pill = "VPQN · Disconnected"
	}
	_, err := fmt.Fprintln(out, pill)
	return err
}

func usage(w io.Writer, code int) {
	fmt.Fprintln(w, "usage: vpqn up|link|unlink|devices|doctor|events|health|status|heal|exit-nodes|exit-node|proxy|fetch|pqcheck|verify-log ...")
	os.Exit(code)
}
