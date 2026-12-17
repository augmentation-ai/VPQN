package vpqn

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tsnet"

	"github.com/tailscale/wireguard-go/tun"
)

// ErrNeedsKey means a keyless restart found saved state that provably never
// completed a join (for example the app died mid-join) and the coordinator
// asks for a login. The proof: the saved state reads cleanly, holds no node
// identity the coordinator ever issued, and there is no joined marker. Only
// then is the half-made state safe to forget and enrol again. Anything less
// certain is ErrLoggedOut. The node never falls back to an interactive login
// on a restart.
var ErrNeedsKey = errors.New("vpqn: this device never finished joining the network; enrol again for a new key")

// ErrLoggedOut means this device did join before, but the coordinator now asks
// it to log in (it was removed or its key expired). Its identity is kept: only
// an explicit re-link or Leave decides what happens next, so a removal on the
// coordinator is never undone by an automatic re-enrolment.
var ErrLoggedOut = errors.New("vpqn: this device was removed from the network or its key expired; link it again")

// ErrControlMismatch means a keyless restart named a coordinator other than the
// one this device joined. Nothing is written; the saved identity stays.
var ErrControlMismatch = errors.New("vpqn: this device belongs to a different coordination server")

// Config for one app instance joining the user's network.
type Config struct {
	Dir        string   // state: node key, event log, API token
	ControlURL string   // the operator’s coordinator (headscale)
	AuthKey    string   // pre-auth key, or "" to sign in through the browser (OIDC)
	Hostname   string   // name shown to the user
	Tags       []string // e.g. tag:app
	PQMode     PQMode
	PQPort     int    // mesh-only PQ TLS port (default 8443)
	APIAddr    string // local API, loopback only (default 127.0.0.1:0)
	Ephemeral  bool
	Logf       func(string, ...any)
	Interval   time.Duration // watcher interval (default 15s)
	// JoinTimeout bounds the join (0 = wait as long as ctx allows). Apps set
	// it so a node stuck waiting for a sign-in does not hang the app.
	JoinTimeout time.Duration
	// SuperviseEvery is the health check interval of the supervisor (default 5s).
	SuperviseEvery time.Duration
	// Enroll, when set, is called (with retries) to get the control URL and a
	// single-use key if this node has no saved state: the link-token path
	// (DESIGN.md "Enrolment"). It is never called once the node has joined.
	Enroll func(ctx context.Context) (controlURL, authKey string, err error)
	// UseTunFD attaches an OS-managed TUN file descriptor (e.g. Android
	// VpnService.Builder.establish().detachFd()) to tsnet.Server.Tun so OS
	// sockets (including browsers) route over VPQN without stock
	// Tailscale. Ownership of TunFD transfers to Start (closed on error too).
	UseTunFD bool
	TunFD    int
	TunMTU   int
}

// Node is a running app instance on the network.
type Node struct {
	cfg   Config
	srv   *tsnet.Server
	lc    *local.Client
	Log   *EventLog
	cert  tls.Certificate
	token string
	api   net.Listener
	mu    sync.Mutex
	last  []Device
	// Left is closed when the node was told to leave the network (unlink).
	Left     chan struct{}
	leftOnce sync.Once
	// LoggedOut is closed when the coordinator says this running node must
	// log in again (it was removed or its key expired), also when the start
	// itself was satisfied from a cached network map. The node is closed
	// then; its identity stays on disk (see ErrLoggedOut).
	LoggedOut  chan struct{}
	logoutOnce sync.Once
	closed     chan struct{} // closed by Close
	closeOnce  sync.Once
	// supervisor state (supervisor.go)
	heals          int
	lastHeal       time.Time
	lastHealReason string
	proxyOn        bool
	tunMode        bool
	tunName        string
}

// Start joins the network and starts the PQ listener, the watcher and the local API.
func Start(ctx context.Context, c Config) (*Node, error) {
	fdOwned := c.UseTunFD && c.TunFD > 0
	var tunDev tun.Device
	tunHandedToSrv := false
	defer func() {
		if fdOwned {
			CloseRawFD(c.TunFD)
		}
		if tunDev != nil && !tunHandedToSrv {
			_ = tunDev.Close()
		}
	}()
	if c.UseTunFD && c.TunFD <= 0 {
		return nil, fmt.Errorf("vpqn: invalid tun fd %d", c.TunFD)
	}
	if c.Dir == "" || c.Hostname == "" {
		return nil, errors.New("vpqn: Dir and Hostname are required")
	}
	// One absolute Dir for the node's whole life: Leave, the leave API and every
	// saved path then name the same directory even if the process changes its
	// working directory, so a relative start can always be wiped.
	abs, err := filepath.Abs(c.Dir)
	if err != nil {
		return nil, fmt.Errorf("vpqn: state directory: %w", err)
	}
	c.Dir = abs
	if c.PQPort == 0 {
		c.PQPort = 8443
	}
	if c.APIAddr == "" {
		c.APIAddr = "127.0.0.1:0"
	}
	if c.Interval == 0 {
		c.Interval = 15 * time.Second
	}
	if c.SuperviseEvery == 0 {
		c.SuperviseEvery = 5 * time.Second
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := processEnv(c.Dir); err != nil {
		return nil, err
	}
	_, stateErr := os.Stat(filepath.Join(c.Dir, "tsnet", "tailscaled.state"))
	if stateErr != nil && !errors.Is(stateErr, fs.ErrNotExist) {
		// Unreadable is not absent: never enrol a new identity over one that
		// may still be there.
		return nil, fmt.Errorf("vpqn: cannot read saved state: %w", stateErr)
	}
	hasState := stateErr == nil
	// A keyless restart from saved state: no key in the config or the
	// environment. Only then may a login prompt end the join early.
	restart := hasState && c.AuthKey == "" && os.Getenv("TS_AUTHKEY") == "" && os.Getenv("TS_AUTH_KEY") == ""
	saved, err := readControl(c.Dir)
	if err != nil {
		return nil, fmt.Errorf("vpqn: cannot read the saved coordinator: %w", err)
	}
	controlFileEmpty := saved == ""
	if hasState {
		if saved == "" {
			recovered, rerr := savedControlFromState(c.Dir)
			if rerr != nil {
				return nil, fmt.Errorf("%w: cannot verify saved coordinator: %v", ErrControlMismatch, rerr)
			}
			saved = recovered
		}
		if saved == "" {
			if c.ControlURL != "" {
				return nil, fmt.Errorf("%w: saved identity has no verified coordinator", ErrControlMismatch)
			}
			return nil, errors.New("vpqn: no coordination server (none given and none saved in Dir)")
		}
		if c.ControlURL != "" && !sameControl(c.ControlURL, saved) {
			return nil, ErrControlMismatch
		}
		if c.ControlURL == "" {
			c.ControlURL = saved
		}
	} else {
		if c.Enroll != nil && c.AuthKey == "" {
			cu, key, err := enrollWithRetry(ctx, c)
			if err != nil {
				return nil, err
			}
			c.ControlURL, c.AuthKey = cu, key
		} else if c.ControlURL == "" {
			c.ControlURL = saved
		}
		// Fail closed: with no control URL, tsnet would fall back to a default
		// third-party coordinator. A node only ever talks to the coordinator it
		// was given, and remembers it for restarts.
		if c.ControlURL == "" {
			return nil, errors.New("vpqn: no coordination server (none given and none saved in Dir)")
		}
	}
	if !hasState || controlFileEmpty {
		if err := saveControl(c.Dir, c.ControlURL); err != nil {
			return nil, fmt.Errorf("vpqn: save coordinator: %w", err)
		}
	}
	n := &Node{cfg: c, Left: make(chan struct{}), LoggedOut: make(chan struct{}), closed: make(chan struct{})}
	if c.UseTunFD {
		fdOwned = false // openTunFD takes ownership and closes on error
		dev, tname, terr := openTunFD(c.TunFD, c.TunMTU)
		if terr != nil {
			return nil, terr
		}
		tunDev = dev
		n.tunMode = true
		n.tunName = tname
	}
	n.srv = &tsnet.Server{
		Dir: filepath.Join(c.Dir, "tsnet"), Hostname: c.Hostname, ControlURL: c.ControlURL,
		AuthKey: c.AuthKey, AdvertiseTags: c.Tags, Ephemeral: c.Ephemeral, Logf: c.Logf,
		UserLogf: c.Logf, Tun: tunDev,
	}
	tunHandedToSrv = true
	joinCtx, joinStop := ctx, context.CancelFunc(func() {})
	if c.JoinTimeout > 0 {
		joinCtx, joinStop = context.WithTimeoutCause(ctx, c.JoinTimeout, errJoinTimeout)
	}
	// The join ends for exactly one recorded reason (the first cancel wins):
	// the caller, the timeout, or the coordinator asking a restart to log in.
	upCtx, upCancel := context.WithCancelCause(joinCtx)
	watched := make(chan struct{})
	if restart {
		go func() { defer close(watched); watchNeedsLogin(upCtx, n.srv, upCancel) }()
	} else {
		close(watched)
	}
	_, err = n.srv.Up(upCtx)
	upCancel(nil)
	<-watched // the watcher has stopped before the outcome is read
	loginAsked := errors.Is(context.Cause(upCtx), errLoginRequired)
	joinStop()
	if err != nil {
		n.srv.Close()
		if tunDev != nil {
			_ = tunDev.Close()
		}
		if loginAsked {
			if neverJoined(c.Dir) {
				return nil, ErrNeedsKey
			}
			return nil, ErrLoggedOut
		}
		return nil, fmt.Errorf("vpqn: join: %w", err)
	}
	if err := markJoined(c.Dir); err != nil {
		n.srv.Close()
		return nil, fmt.Errorf("vpqn: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			n.Close()
		}
	}()
	if n.lc, err = n.srv.LocalClient(); err != nil {
		return nil, err
	}
	if n.Log, err = OpenEventLog(filepath.Join(c.Dir, "events.jsonl")); err != nil {
		return nil, fmt.Errorf("vpqn: event log: %w", err)
	}
	if n.cert, err = NewNodeCert(c.Hostname); err != nil {
		return nil, err
	}
	if n.token, err = loadToken(filepath.Join(c.Dir, "api.token")); err != nil {
		return nil, err
	}
	if err := n.servePQ(); err != nil {
		return nil, err
	}
	if err := n.serveAPI(); err != nil {
		return nil, err
	}
	go n.watch(ctx)
	go n.supervise(ctx)
	go n.watchLogout(ctx)
	ok = true
	return n, nil
}

func loadToken(path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil {
		return strings.TrimSpace(string(b)), nil
	}
	b := make([]byte, 32)
	rand.Read(b)
	t := hex.EncodeToString(b)
	return t, os.WriteFile(path, []byte(t+"\n"), 0o600)
}

// enrollWithRetry asks for a key until it gets one or ctx ends: 1, 2, 4 ... 60 s.
func enrollWithRetry(ctx context.Context, c Config) (string, string, error) {
	wait := time.Second
	for {
		cu, key, err := c.Enroll(ctx)
		if err == nil {
			return cu, key, nil
		}
		c.Logf("vpqn: enrol failed (%v); retrying in %s", err, wait)
		log.Printf("vpqn: network not joined yet (%v); retrying in %s", err, wait)
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(wait):
		}
		if wait *= 2; wait > time.Minute {
			wait = time.Minute
		}
	}
}

func saveControl(dir, u string) error {
	p := filepath.Join(dir, "control.url")
	f, err := os.OpenFile(p+".tmp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write([]byte(u + "\n"))
	serr := f.Sync()
	if err := errors.Join(werr, serr, f.Close()); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}
func loadControl(dir string) string {
	u, _ := readControl(dir)
	return u
}

func sameControl(a, b string) bool {
	return strings.TrimRight(strings.TrimSpace(a), "/") == strings.TrimRight(strings.TrimSpace(b), "/")
}

// savedControlFromState recovers a single verified coordinator URL from
// tsnet/tailscaled.state when control.url is absent or empty. It inspects
// _profiles (LoginProfile.ControlURL) and profile-* (Prefs.ControlURL) and
// returns a URL only when every recorded value agrees on one non-empty server.
func savedControlFromState(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "tsnet", "tailscaled.state"))
	if err != nil {
		return "", err
	}
	var st map[string][]byte
	if err := json.Unmarshal(b, &st); err != nil {
		return "", err
	}
	var found string
	add := func(u string) error {
		u = strings.TrimSpace(u)
		if u == "" {
			return nil
		}
		if found != "" && !sameControl(found, u) {
			return errors.New("multiple saved coordinators in state")
		}
		found = u
		return nil
	}
	if raw := st["_profiles"]; len(raw) > 0 {
		var profiles map[string]struct {
			ControlURL string `json:"ControlURL"`
		}
		if err := json.Unmarshal(raw, &profiles); err != nil {
			return "", err
		}
		for _, p := range profiles {
			if err := add(p.ControlURL); err != nil {
				return "", err
			}
		}
	}
	for k, raw := range st {
		if !strings.HasPrefix(k, "profile-") || len(raw) == 0 {
			continue
		}
		var prefs struct {
			ControlURL string `json:"ControlURL"`
		}
		if err := json.Unmarshal(raw, &prefs); err != nil {
			return "", err
		}
		if err := add(prefs.ControlURL); err != nil {
			return "", err
		}
	}
	return found, nil
}

// readControl returns the saved coordinator; "" with no error only when
// none was saved. A read failure is an error, never an empty answer.
func readControl(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "control.url"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(b)), err
}

// removeAll is os.RemoveAll; tests replace it to make a wipe fail.
var removeAll = os.RemoveAll

// ForgetState wipes a device's network state (node key, saved coordinator,
// joined marker) in dir, so the next Start needs a fresh key. The event log
// and API token stay. The node key goes first: if it cannot be removed, the
// coordinator and marker stay too, so the state still describes the identity
// that is left on disk. A failed wipe returns an error; calling it again is safe.
func ForgetState(dir string) error {
	if dir == "" || !filepath.IsAbs(dir) {
		return errors.New("vpqn: forget: dir must be an absolute path")
	}
	if d := filepath.Clean(dir); d == "/" || d == "." || d == filepath.VolumeName(d)+string(filepath.Separator) {
		return errors.New("vpqn: forget: refusing an empty or root directory")
	}
	if err := removeAll(filepath.Join(dir, "tsnet")); err != nil {
		return fmt.Errorf("vpqn: forget node state: %w", err)
	}
	var errs []error
	for _, f := range []string{joinedFile, "control.url"} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// joinedFile marks that this device's identity completed a join at least once.
const joinedFile = "joined"

// markJoined writes the marker durably (temp file, sync, rename).
func markJoined(dir string) error {
	p := filepath.Join(dir, joinedFile)
	f, err := os.OpenFile(p+".tmp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write([]byte("1\n"))
	serr := f.Sync()
	if err := errors.Join(werr, serr, f.Close()); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

func hasJoined(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, joinedFile))
	return err == nil
}

// neverJoined reports whether dir holds positive proof that no node
// identity was ever persisted locally: no joined marker (definitely absent,
// not merely unreadable), and a saved state that reads and parses cleanly and
// holds exactly one record, a non-empty machine key. That is what an
// interrupted first join leaves. Tailscale writes profile records once the
// coordinator has given the node its identity, so a device set up before the
// joined marker existed, or one that died before writing it, is still
// recognised. Any other or unknown record, or anything unreadable, counts as
// joined: identity is kept unless proven never persisted.
func neverJoined(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, joinedFile)); !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	b, err := os.ReadFile(filepath.Join(dir, "tsnet", "tailscaled.state"))
	if err != nil {
		return false
	}
	var st map[string][]byte
	if err := json.Unmarshal(b, &st); err != nil {
		return false
	}
	return len(st) == 1 && len(st["_machinekey"]) > 0
}

// Leave closes the node and wipes its network state (used on unlink).
// On a failed wipe, ForgetState (or mobile.Forget) can be called again.
func (n *Node) Leave() error {
	err := errors.Join(n.Close(), ForgetState(n.cfg.Dir))
	n.leftOnce.Do(func() { close(n.Left) })
	return err
}

// APIAddr is where the local API listens.
func (n *Node) APIAddr() string { return n.api.Addr().String() }

// SelfIP returns this node's authenticated VPQN IPv4 address (100.x.y.z) or "".
func (n *Node) SelfIP() string {
	if n == nil || n.srv == nil {
		return ""
	}
	if v4, _ := n.srv.TailscaleIPs(); v4.IsValid() {
		return v4.String()
	}
	if n.lc != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if st, err := n.lc.StatusWithoutPeers(ctx); err == nil && st != nil {
			for _, ip := range st.TailscaleIPs {
				if ip.Is4() {
					return ip.String()
				}
			}
		}
	}
	return ""
}

// TunActive reports whether this node is attached to an OS TUN file descriptor.
func (n *Node) TunActive() bool { return n != nil && n.tunMode }

// TunName returns the OS TUN interface name when TunActive is true (e.g. "tun0").
func (n *Node) TunName() string {
	if n == nil {
		return ""
	}
	return n.tunName
}

// CertFingerprint is this node's PQ listener certificate pin.
func (n *Node) CertFingerprint() string { return Fingerprint(n.cert.Certificate[0]) }

// Dial reaches a device on the network from inside the app (no OS VPN needed).
func (n *Node) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return n.srv.Dial(ctx, network, addr)
}

// HTTPClient talks to devices on the network.
func (n *Node) HTTPClient() *http.Client { return n.srv.HTTPClient() }

// DialPQ opens a post-quantum TLS connection to another app instance.
func (n *Node) DialPQ(ctx context.Context, addr, pin string) (*tls.Conn, error) {
	raw, err := n.srv.Dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, ClientConfig(n.cfg.PQMode, pin))
	if err := c.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

// Devices lists the network as this node sees it.
func (n *Node) Devices(ctx context.Context, probe bool) ([]Device, error) {
	st, err := n.lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	var p Pinger
	if probe {
		p = n.lc
	}
	devs := Devices(ctx, st, p)
	if probe { // the probe may have opened sessions: read their protocol now
		if st2, err := n.lc.Status(ctx); err == nil {
			for i := range devs {
				for _, ps := range st2.Peer {
					if ps != nil && ps.PublicKey.String() == devs[i].NodeKey {
						devs[i].Protocol, devs[i].Encryption = ps.Protocol, EncryptionOf(ps.Protocol)
					}
				}
			}
		}
	}
	return devs, nil
}

// Doctor runs the assistant rules against the live network.
func (n *Node) Doctor(ctx context.Context) ([]Finding, error) {
	st, err := n.lc.Status(ctx)
	if err != nil {
		return Doctor(DoctorInput{Now: time.Now()}), nil
	}
	devs := Devices(ctx, st, n.lc)
	return Doctor(DoctorInput{Status: st, Devices: devs, Known: KnownKeys(filepath.Join(n.cfg.Dir, "events.jsonl")), Now: time.Now()}), nil
}

func (n *Node) servePQ() error {
	ln, err := n.srv.Listen("tcp", fmt.Sprintf(":%d", n.cfg.PQPort))
	if err != nil {
		return err
	}
	tl := tls.NewListener(ln, ServerConfig(n.cert, n.cfg.PQMode))
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go n.handlePQ(c.(*tls.Conn))
		}
	}()
	return nil
}

func (n *Node) handlePQ(c *tls.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.Handshake(); err != nil {
		n.Log.Append(Event{Kind: "pq-refused", Data: map[string]string{"from": c.RemoteAddr().String(), "error": err.Error()}})
		return
	}
	who := "unknown"
	if w, err := n.lc.WhoIs(context.Background(), c.RemoteAddr().String()); err == nil && w.Node != nil {
		who = w.Node.ComputedName
		if w.UserProfile != nil && w.UserProfile.LoginName != "" {
			who += " (" + w.UserProfile.LoginName + ")"
		}
	}
	cs := c.ConnectionState()
	fmt.Fprintf(c, "hello %s from %s over %s\n", who, n.cfg.Hostname, Describe(cs))
	if !IsPQ(cs) {
		n.Log.Append(Event{Kind: "pq-fallback", Device: who, Data: map[string]string{"curve": cs.CurveID.String()}})
	}
}

func (n *Node) watch(ctx context.Context) {
	t := time.NewTicker(n.cfg.Interval)
	defer t.Stop()
	for {
		devs, err := n.Devices(ctx, false)
		if err == nil {
			n.mu.Lock()
			for _, e := range Diff(n.last, devs) {
				if _, err := n.Log.Append(e); err != nil {
					log.Printf("vpqn: event log: %v", err)
				}
			}
			n.last = devs
			n.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (n *Node) serveAPI() error {
	if !strings.HasPrefix(n.cfg.APIAddr, "127.0.0.1:") && !strings.HasPrefix(n.cfg.APIAddr, "[::1]:") {
		return errors.New("vpqn: the local API must listen on loopback")
	}
	ln, err := net.Listen("tcp", n.cfg.APIAddr)
	if err != nil {
		return err
	}
	n.api = ln
	mux := http.NewServeMux()
	j := func(w http.ResponseWriter, v any, err error) {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(500)
			v = map[string]string{"error": err.Error()}
		}
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		e.Encode(v)
	}
	mux.HandleFunc("GET /v1/devices", func(w http.ResponseWriter, r *http.Request) {
		d, err := n.Devices(r.Context(), r.URL.Query().Get("probe") == "1")
		j(w, d, err)
	})
	mux.HandleFunc("GET /v1/doctor", func(w http.ResponseWriter, r *http.Request) {
		f, err := n.Doctor(r.Context())
		j(w, f, err)
	})
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		e, err := ReadEvents(filepath.Join(n.cfg.Dir, "events.jsonl"))
		if os.IsNotExist(err) {
			e, err = []Event{}, nil
		}
		j(w, e, err)
	})
	mux.HandleFunc("GET /v1/verify-log", func(w http.ResponseWriter, r *http.Request) {
		c, err := VerifyLog(filepath.Join(n.cfg.Dir, "events.jsonl"))
		j(w, map[string]any{"events": c, "intact": err == nil}, err)
	})
	// The answer comes after the wipe, so "left" is only true when it worked,
	// and the complete Content-Length-framed body is written and flushed before
	// Left is closed (an embedder may exit immediately on Left).
	mux.HandleFunc("POST /v1/leave", func(w http.ResponseWriter, r *http.Request) {
		n.srv.Close() // the API listener stays up to answer
		err := ForgetState(n.cfg.Dir)
		var v any = map[string]bool{"left": err == nil}
		status := http.StatusOK
		if err != nil {
			status = http.StatusInternalServerError
			v = map[string]string{"error": err.Error()}
		}
		body, _ := json.MarshalIndent(v, "", "  ")
		body = append(body, '\n')
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Connection", "close")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		if f, ok := w.(http.Flusher); ok {
			f.Flush() // full fixed-length response is on the wire before Left closes
		}
		if err == nil {
			n.leftOnce.Do(func() { close(n.Left) })
		}
	})
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		h, err := n.Health(r.Context())
		j(w, h, err)
	})
	mux.HandleFunc("POST /v1/heal", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 200))
		reason := strings.TrimSpace(string(b))
		if reason == "" {
			reason = "asked"
		}
		err := n.Heal(r.Context(), reason)
		j(w, map[string]bool{"healed": err == nil}, err)
	})
	mux.HandleFunc("GET /v1/exit-nodes", func(w http.ResponseWriter, r *http.Request) {
		e, err := n.ExitNodes(r.Context())
		j(w, e, err)
	})
	// Body: the exit node's id or name, or empty to turn it off.
	mux.HandleFunc("POST /v1/exit-node", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 300))
		name, err := n.SetExitNode(r.Context(), strings.TrimSpace(string(b)))
		j(w, map[string]any{"exit_node": name, "on": name != ""}, err)
	})
	mux.HandleFunc("POST /v1/proxy", func(w http.ResponseWriter, r *http.Request) {
		addr, user, pass, err := n.Proxy()
		j(w, map[string]string{"socks5": addr, "username": user, "password": pass}, err)
	})
	mux.HandleFunc("GET /v1/self", func(w http.ResponseWriter, r *http.Request) {
		j(w, map[string]any{
			"hostname":       n.cfg.Hostname,
			"pq_port":        n.cfg.PQPort,
			"pq_cert_sha256": n.CertFingerprint(),
			"self_ip":        n.SelfIP(),
			"tun_active":     n.TunActive(),
			"tun_name":       n.TunName(),
		}, nil)
	})
	mux.HandleFunc("POST /v1/pqcheck", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 512))
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		c, err := n.DialPQ(ctx, strings.TrimSpace(string(b)), "")
		if err != nil {
			j(w, nil, err)
			return
		}
		defer c.Close()
		line, _ := io.ReadAll(io.LimitReader(c, 512))
		j(w, map[string]any{"pq": IsPQ(c.ConnectionState()), "handshake": Describe(c.ConnectionState()), "server_says": strings.TrimSpace(string(line))}, nil)
	})
	// Clients reach devices through this: a GET to a device on the network,
	// subject to the network's sharing rules (the ACL is enforced by the peers).
	mux.HandleFunc("POST /v1/fetch", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 2048))
		u := strings.TrimSpace(string(b))
		if !strings.HasPrefix(u, "http://") {
			j(w, nil, errors.New("only http:// URLs on the network (use the PQ port for app-to-app)"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		resp, err := n.HTTPClient().Do(req)
		if err != nil {
			j(w, nil, err)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		j(w, map[string]any{"status": resp.StatusCode, "body": string(body)}, nil)
	})
	auth := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(n.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
	go http.Serve(ln, auth)
	return nil
}

// Close leaves the network (the node stays registered unless Ephemeral).
// Calling it again is a no-op.
func (n *Node) Close() error {
	n.closeOnce.Do(func() { close(n.closed) })
	if n.api != nil {
		n.api.Close()
	}
	if err := n.srv.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

var (
	errLoginRequired = errors.New("vpqn: coordinator asked a keyless restart to log in")
	errJoinTimeout   = errors.New("vpqn: join timed out")
)

// processEnv sets the process-wide Tailscale settings this library needs.
// TS_LOGS_DIR: Tailscale fixes a logs directory per node at start; with no
// HOME, cwd "/" and no writable temp dir (an Android app) its fallback
// panics. An embedder may set TS_LOGS_DIR to its own stable private
// directory; otherwise, or when the one set before is gone, it points at
// this node's Dir/tslogs. Serialized, so concurrent first starts cannot race.
var envMu sync.Mutex

func processEnv(dir string) error {
	envMu.Lock()
	defer envMu.Unlock()
	os.Setenv("TS_NO_LOGS_NO_SUPPORT", "true") // never send logs to Tailscale Inc
	if d := os.Getenv("TS_LOGS_DIR"); d != "" {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			return nil
		}
	}
	d := filepath.Join(dir, "tslogs")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return fmt.Errorf("vpqn: logs dir: %w", err)
	}
	return os.Setenv("TS_LOGS_DIR", d)
}

// watchLogout makes a confirmed removal authoritative over a start that a
// cached network map satisfied. With a cached map the backend stays Running
// even after the coordinator refuses the node; the refusal shows as a pending
// login URL (or, with coordinators that say so, NeedsLogin). Either one closes
// the node and LoggedOut. A coordinator outage sends neither, so cached
// restarts through an outage keep working.
func (n *Node) watchLogout(ctx context.Context) {
	t := time.NewTicker(logoutEvery)
	defer t.Stop()
	for {
		if st, err := n.lc.Status(ctx); err == nil && (st.AuthURL != "" || st.BackendState == ipn.NeedsLogin.String()) {
			if n.Log != nil {
				n.Log.Append(Event{Kind: "logged-out", Data: map[string]string{"why": "the coordinator asked this device to log in again"}})
			}
			n.Close()
			n.logoutOnce.Do(func() { close(n.LoggedOut) })
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-n.closed:
			return
		case <-t.C:
		}
	}
}

// logoutEvery is how often a running node checks for a coordinator refusal.
var logoutEvery = 2 * time.Second

// watchNeedsLogin ends a keyless restart as soon as the coordinator says this
// device must log in, recording errLoginRequired as the join's cancel cause.
// It runs only for restarts from saved state with no key; first joins (keyed
// or interactive sign-in) are never cut short.
func watchNeedsLogin(ctx context.Context, srv *tsnet.Server, stop context.CancelCauseFunc) {
	lc, err := srv.LocalClient()
	if err != nil {
		return
	}
	w, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		return
	}
	defer w.Close()
	for {
		nt, err := w.Next()
		if err != nil {
			return
		}
		if nt.State != nil && *nt.State == ipn.Running {
			return
		}
		if (nt.State != nil && *nt.State == ipn.NeedsLogin) || (nt.BrowseToURL != nil && *nt.BrowseToURL != "") {
			stop(errLoginRequired)
			return
		}
	}
}
