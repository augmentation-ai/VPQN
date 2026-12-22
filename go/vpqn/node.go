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
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	if ctx == nil {
		ctx = context.Background()
	}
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
	if strings.TrimSpace(c.Dir) == "" || hasPathControlChar(c.Dir) {
		return nil, errors.New("vpqn: invalid Dir")
	}
	if strings.TrimSpace(c.Hostname) == "" || hasPathControlChar(c.Hostname) {
		return nil, errors.New("vpqn: invalid Hostname")
	}
	if hasPathControlChar(c.ControlURL) {
		return nil, errors.New("vpqn: invalid ControlURL")
	}
	if hasPathControlChar(c.AuthKey) {
		return nil, errors.New("vpqn: invalid AuthKey")
	}
	if hasPathControlChar(c.APIAddr) {
		return nil, errors.New("vpqn: invalid APIAddr")
	}
	if c.APIAddr != "" && !strings.HasPrefix(c.APIAddr, "127.0.0.1:") && !strings.HasPrefix(c.APIAddr, "[::1]:") {
		return nil, errors.New("vpqn: invalid APIAddr: the local API must listen on loopback")
	}
	if c.PQPort < 0 || c.PQPort > 65535 {
		return nil, fmt.Errorf("vpqn: invalid PQPort %d", c.PQPort)
	}
	if c.Interval < 0 || c.SuperviseEvery < 0 || c.JoinTimeout < 0 {
		return nil, errors.New("vpqn: negative interval or timeout")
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

func hasPathControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func writeFileAtomicNoFollow(dir, name string, data []byte) error {
	if strings.TrimSpace(dir) == "" || hasPathControlChar(dir) {
		return errors.New("vpqn: invalid target directory")
	}
	if strings.TrimSpace(name) == "" || hasPathControlChar(name) || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return errors.New("vpqn: invalid target filename")
	}
	p := filepath.Join(dir, name)
	f, err := os.CreateTemp(dir, "."+name+".tmp.*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	if err := errors.Join(werr, serr, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(path) == "" || hasPathControlChar(path) {
		return nil, errors.New("vpqn: invalid file path")
	}
	if maxBytes <= 0 {
		return nil, errors.New("vpqn: maxBytes must be positive")
	}
	if maxBytes == math.MaxInt64 {
		maxBytes = math.MaxInt64 - 1
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("vpqn: path must be a regular file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		return nil, errors.New("vpqn: path must not be hardlinked")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("vpqn: file exceeds %d byte limit", maxBytes)
	}
	return b, nil
}

func isBearerAuthorized(hdr, token string) bool {
	if strings.TrimSpace(token) == "" || hasPathControlChar(token) {
		return false
	}
	got, ok := strings.CutPrefix(hdr, "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

func loadToken(path string) (string, error) {
	b, err := readFileNoFollow(path, 4096)
	if err == nil {
		t := strings.TrimSpace(string(b))
		if t == "" || strings.ContainsAny(t, "\r\n\x00") {
			return "", errors.New("vpqn: API token file must contain a single non-empty line without NUL")
		}
		if hasPathControlChar(t) {
			return "", errors.New("vpqn: API token file contains control character")
		}
		return t, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("vpqn: generate token: %w", err)
	}
	t := hex.EncodeToString(raw)
	if err := writeFileAtomicNoFollow(filepath.Dir(path), filepath.Base(path), []byte(t+"\n")); err != nil {
		return "", err
	}
	return t, nil
}

// enrollWithRetry asks for a key until it gets one or ctx ends: 1, 2, 4 ... 60 s.
func enrollWithRetry(ctx context.Context, c Config) (string, string, error) {
	if c.Enroll == nil {
		return "", "", errors.New("vpqn: enroll callback not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	wait := time.Second
	for {
		cu, key, err := c.Enroll(ctx)
		if err == nil {
			return cu, key, nil
		}
		if c.Logf != nil {
			c.Logf("vpqn: enrol failed (%v); retrying in %s", err, wait)
		}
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
	if strings.TrimSpace(u) == "" || hasPathControlChar(u) {
		return errors.New("vpqn: invalid coordinator URL")
	}
	return writeFileAtomicNoFollow(dir, "control.url", []byte(u+"\n"))
}
func loadControl(dir string) string {
	u, _ := readControl(dir)
	return u
}

func sameControl(a, b string) bool {
	if hasPathControlChar(a) || hasPathControlChar(b) {
		return false
	}
	na := strings.TrimRight(strings.TrimSpace(a), "/")
	nb := strings.TrimRight(strings.TrimSpace(b), "/")
	if na == "" || nb == "" {
		return false
	}
	return na == nb
}

func rejectStrictStateJSON(raw []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("expected JSON object")
	}
	if err := scanJSONNoDup(dec, tok, true, 0); err != nil {
		return err
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return nil
}

// savedControlFromState recovers a single verified coordinator URL from
// tsnet/tailscaled.state when control.url is absent or empty. It inspects
// _profiles (LoginProfile.ControlURL) and profile-* (Prefs.ControlURL) and
// returns a URL only when every recorded value agrees on one non-empty server.
func savedControlFromState(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" || hasPathControlChar(dir) {
		return "", errors.New("vpqn: invalid state directory")
	}
	b, err := readFileNoFollow(filepath.Join(dir, "tsnet", "tailscaled.state"), 4<<20)
	if err != nil {
		return "", err
	}
	if err := rejectStrictStateJSON(b); err != nil {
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
	if strings.TrimSpace(dir) == "" || hasPathControlChar(dir) {
		return "", errors.New("vpqn: invalid state directory")
	}
	b, err := readFileNoFollow(filepath.Join(dir, "control.url"), 4096)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	u := strings.TrimSpace(string(b))
	if hasPathControlChar(u) {
		return "", errors.New("vpqn: control.url contains control character")
	}
	return u, nil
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
		return errors.New("vpqn: forget: dir must be an absolute path without control characters")
	}
	for i := 0; i < len(dir); i++ {
		if dir[i] < 0x20 || dir[i] == 0x7f {
			return errors.New("vpqn: forget: dir must be an absolute path without control characters")
		}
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
	return writeFileAtomicNoFollow(dir, joinedFile, []byte("1\n"))
}

func hasJoined(dir string) bool {
	if strings.TrimSpace(dir) == "" || hasPathControlChar(dir) {
		return false
	}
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
	if strings.TrimSpace(dir) == "" || hasPathControlChar(dir) {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, joinedFile)); !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	b, err := readFileNoFollow(filepath.Join(dir, "tsnet", "tailscaled.state"), 4<<20)
	if err != nil {
		return false
	}
	if err := rejectStrictStateJSON(b); err != nil {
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
	if n == nil {
		return errors.New("vpqn: node not initialized")
	}
	err := errors.Join(n.Close(), ForgetState(n.cfg.Dir))
	if n.Left != nil {
		n.leftOnce.Do(func() { close(n.Left) })
	}
	return err
}

// APIAddr is where the local API listens.
func (n *Node) APIAddr() string {
	if n == nil || n.api == nil {
		return ""
	}
	addr := n.api.Addr()
	if addr == nil {
		return ""
	}
	return addr.String()
}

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
func (n *Node) CertFingerprint() string {
	if n == nil || len(n.cert.Certificate) == 0 {
		return ""
	}
	return Fingerprint(n.cert.Certificate[0])
}

// Dial reaches a device on the network from inside the app (no OS VPN needed).
func (n *Node) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if strings.TrimSpace(network) == "" || hasPathControlChar(network) {
		return nil, errors.New("vpqn: invalid dial network")
	}
	if strings.TrimSpace(addr) == "" || hasPathControlChar(addr) {
		return nil, errors.New("vpqn: invalid dial address")
	}
	if n == nil || n.srv == nil {
		return nil, errors.New("vpqn: node not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return n.srv.Dial(ctx, network, addr)
}

// HTTPClient talks to devices on the network.
func (n *Node) HTTPClient() *http.Client {
	if n == nil || n.srv == nil {
		return nil
	}
	return n.srv.HTTPClient()
}

// DialPQ opens a post-quantum TLS connection to another app instance.
func (n *Node) DialPQ(ctx context.Context, addr, pin string) (*tls.Conn, error) {
	if strings.TrimSpace(addr) == "" || hasPathControlChar(addr) {
		return nil, errors.New("vpqn: control character or empty dial address")
	}
	if hasPathControlChar(pin) {
		return nil, errors.New("vpqn: control character in certificate pin")
	}
	if pin != "" {
		if len(pin) != 64 {
			return nil, errors.New("vpqn: invalid certificate pin format")
		}
		for i := 0; i < 64; i++ {
			c := pin[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return nil, errors.New("vpqn: invalid certificate pin format")
			}
		}
	}
	if n == nil || n.srv == nil {
		return nil, errors.New("vpqn: node not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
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
	if n == nil || n.lc == nil {
		return nil, errors.New("vpqn: node not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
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
		if st2, err := n.lc.Status(ctx); err == nil && st2 != nil {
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
	if n == nil || n.lc == nil {
		return nil, errors.New("vpqn: node not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	st, err := n.lc.Status(ctx)
	if err != nil {
		return Doctor(DoctorInput{Now: time.Now()}), nil
	}
	devs := Devices(ctx, st, n.lc)
	return Doctor(DoctorInput{Status: st, Devices: devs, Known: KnownKeys(filepath.Join(n.cfg.Dir, "events.jsonl")), Now: time.Now()}), nil
}

func validateAPIReason(raw []byte) (string, error) {
	reason := strings.TrimSpace(string(raw))
	if hasPathControlChar(reason) {
		return "", errors.New("vpqn: heal reason contains control character")
	}
	if reason == "" {
		return "asked", nil
	}
	return reason, nil
}

func validateFetchURL(raw []byte) (string, error) {
	u := strings.TrimSpace(string(raw))
	if hasPathControlChar(u) {
		return "", errors.New("vpqn: fetch URL contains control character")
	}
	if !strings.HasPrefix(u, "http://") {
		return "", errors.New("only http:// URLs on the network (use the PQ port for app-to-app)")
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return "", errors.New("vpqn: invalid fetch URL")
	}
	return u, nil
}

func (n *Node) servePQ() error {
	if n == nil {
		return errors.New("vpqn: node not initialized")
	}
	if n.cfg.PQPort <= 0 || n.cfg.PQPort > 65535 {
		return fmt.Errorf("vpqn: invalid PQ port %d", n.cfg.PQPort)
	}
	if n.srv == nil {
		return errors.New("vpqn: node not initialized")
	}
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
	if n == nil || c == nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.Handshake(); err != nil {
		from := ""
		if ra := c.RemoteAddr(); ra != nil {
			from = ra.String()
		}
		n.Log.Append(Event{Kind: "pq-refused", Data: map[string]string{"from": from, "error": err.Error()}})
		return
	}
	who := "unknown"
	if n.lc != nil && c.RemoteAddr() != nil {
		if w, err := n.lc.WhoIs(context.Background(), c.RemoteAddr().String()); err == nil && w != nil && w.Node != nil {
			who = w.Node.ComputedName
			if w.UserProfile != nil && w.UserProfile.LoginName != "" {
				who += " (" + w.UserProfile.LoginName + ")"
			}
		}
	}
	cs := c.ConnectionState()
	fmt.Fprintf(c, "hello %s from %s over %s\n", who, n.cfg.Hostname, Describe(cs))
	if !IsPQ(cs) {
		n.Log.Append(Event{Kind: "pq-fallback", Device: who, Data: map[string]string{"curve": cs.CurveID.String()}})
	}
}

func (n *Node) watch(ctx context.Context) {
	if n == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	interval := n.cfg.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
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
	if n == nil {
		return errors.New("vpqn: node not initialized")
	}
	if hasPathControlChar(n.cfg.APIAddr) {
		return errors.New("vpqn: API address contains control character")
	}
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
		if n.srv != nil {
			n.srv.Close() // the API listener stays up to answer
		}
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
		var b []byte
		if r.Body != nil {
			b, _ = io.ReadAll(io.LimitReader(r.Body, 200))
		}
		reason, rerr := validateAPIReason(b)
		if rerr != nil {
			j(w, nil, rerr)
			return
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
		var b []byte
		if r.Body != nil {
			b, _ = io.ReadAll(io.LimitReader(r.Body, 300))
		}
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
		var b []byte
		if r.Body != nil {
			b, _ = io.ReadAll(io.LimitReader(r.Body, 512))
		}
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
		var b []byte
		if r.Body != nil {
			b, _ = io.ReadAll(io.LimitReader(r.Body, 2048))
		}
		u, uerr := validateFetchURL(b)
		if uerr != nil {
			j(w, nil, uerr)
			return
		}
		hc := n.HTTPClient()
		if hc == nil {
			j(w, nil, errors.New("vpqn: node not initialized"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			j(w, nil, fmt.Errorf("invalid url: %w", err))
			return
		}
		resp, err := hc.Do(req)
		if err != nil {
			j(w, nil, err)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		j(w, map[string]any{"status": resp.StatusCode, "body": string(body)}, nil)
	})
	auth := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isBearerAuthorized(r.Header.Get("Authorization"), n.token) {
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
	if n == nil {
		return nil
	}
	if n.closed != nil {
		n.closeOnce.Do(func() { close(n.closed) })
	}
	if n.api != nil {
		n.api.Close()
	}
	if n.srv == nil {
		return nil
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
	if strings.TrimSpace(dir) == "" || hasPathControlChar(dir) {
		return errors.New("vpqn: invalid state directory for logs")
	}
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
	if n == nil || n.lc == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	every := logoutEvery
	if every <= 0 {
		every = 2 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if st, err := n.lc.Status(ctx); err == nil && st != nil && (st.AuthURL != "" || st.BackendState == ipn.NeedsLogin.String()) {
			if n.Log != nil {
				n.Log.Append(Event{Kind: "logged-out", Data: map[string]string{"why": "the coordinator asked this device to log in again"}})
			}
			n.Close()
			if n.LoggedOut != nil {
				n.logoutOnce.Do(func() { close(n.LoggedOut) })
			}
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
	if srv == nil || stop == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	lc, err := srv.LocalClient()
	if err != nil || lc == nil {
		return
	}
	w, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil || w == nil {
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
