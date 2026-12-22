// Package mobile is the gomobile-friendly surface of vpqn for the Android
// app and the desktop apps that embed vpqn. Build the Android
// library with:  gomobile bind -target=android -androidapi 26 -o vpqn.aar ./mobile
// It runs the network inside the app (userspace), so no OS VPN permission is
// needed for the app's own traffic.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/augmentation-ai/vpqn/vpqn"
)

var (
	mu     sync.Mutex
	node   *vpqn.Node
	cancel context.CancelFunc
	// joining is the one Start in flight. It stays set until that Start has
	// really finished (cleanup included), so a Stop followed at once by a new
	// Start cannot run two joins on the same directory.
	joining *attempt
)

type attempt struct {
	cancel  context.CancelFunc
	stopped bool // Stop ran while this attempt was joining
}

// startNode is vpqn.Start; tests replace it.
var startNode = vpqn.Start

// JoinTimeout bounds Start's join, so a node waiting for a sign-in that never
// comes does not hang the app.
const JoinTimeout = 60 * time.Second

// joinTimeout is JoinTimeout; tests shorten it.
var joinTimeout = JoinTimeout

// Start joins the network in userspace-only mode (no OS VPN). authKey may be ""
// (then the app opens the sign-in page that the control server returns, which
// goes through the OIDC provider). controlURL may be "" on a restart: the node
// uses the server it joined before, and refuses to start if there is none. Stop
// may be called while Start is still joining; Start then returns an error.
func Start(dir, controlURL, authKey, hostname, tags string) error {
	return startInternal(dir, controlURL, authKey, hostname, tags, false, -1, 0)
}

// StartWithTun joins the network and, when tunFd > 0, attaches that OS TUN file
// descriptor (e.g. Android VpnService.Builder.establish().detachFd()) so OS
// sockets (including browsers) route through VPQN without stock
// Tailscale. Passing tunFd < 0 runs userspace-only mode identical to Start.
// Passing tunFd == 0 fails closed. Ownership of tunFd (>0) transfers to this
// call and is closed on every error path.
func StartWithTun(dir, controlURL, authKey, hostname, tags string, tunFd int, mtu int) error {
	if tunFd == 0 {
		return errors.New("invalid tun fd: 0")
	}
	if tunFd < 0 {
		return startInternal(dir, controlURL, authKey, hostname, tags, false, -1, 0)
	}
	return startInternal(dir, controlURL, authKey, hostname, tags, true, tunFd, mtu)
}

func startInternal(dir, controlURL, authKey, hostname, tags string, useTun bool, tunFd int, mtu int) error {
	if dir == "" || strings.TrimSpace(dir) != dir || len(dir) > 4096 {
		if useTun && tunFd > 0 {
			vpqn.CloseRawFD(tunFd)
		}
		return errors.New("vpqn: invalid dir")
	}
	if hasControlChar(dir) || hasControlChar(controlURL) || hasControlChar(authKey) || hasControlChar(hostname) || hasControlChar(tags) {
		if useTun && tunFd > 0 {
			vpqn.CloseRawFD(tunFd)
		}
		return errors.New("vpqn: start argument contains control character")
	}
	mu.Lock()
	if node != nil {
		mu.Unlock()
		if useTun && tunFd > 0 {
			vpqn.CloseRawFD(tunFd)
		}
		return errors.New("already started")
	}
	if joining != nil {
		mu.Unlock()
		if useTun && tunFd > 0 {
			vpqn.CloseRawFD(tunFd)
		}
		return errors.New("busy: an earlier start is still finishing; try again")
	}
	ctx, c := context.WithCancel(context.Background())
	me := &attempt{cancel: c}
	joining = me
	mu.Unlock()
	cfg := vpqn.Config{
		Dir:         dir,
		ControlURL:  controlURL,
		AuthKey:     authKey,
		Hostname:    hostname,
		PQMode:      vpqn.PQRequire,
		JoinTimeout: joinTimeout,
		UseTunFD:    useTun,
		TunFD:       tunFd,
		TunMTU:      mtu,
	}
	if tags != "" {
		var cleanTags []string
		for _, rawTag := range strings.Split(tags, ",") {
			if t := strings.TrimSpace(rawTag); t != "" {
				cleanTags = append(cleanTags, t)
			}
		}
		cfg.Tags = cleanTags
	}
	n, err := startNode(ctx, cfg)
	if err != nil && errors.Is(err, vpqn.ErrNeedsKey) {
		// Saved state that provably never joined (e.g. the app died
		// mid-join): forget it, so the app's next try enrols for a fresh key.
		// Done while this attempt still owns the directory. ErrLoggedOut is
		// never wiped here: only the app's explicit Forget does that.
		if ferr := vpqn.ForgetState(dir); ferr != nil {
			err = errors.Join(err, ferr)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	joining = nil
	if err == nil && n == nil {
		err = errors.New("vpqn: start returned nil node")
	}
	if err == nil && me.stopped {
		n.Close()
		err = errors.New("stopped while joining")
	}
	if err != nil {
		c()
		return err
	}
	node, cancel = n, c
	return nil
}

func get() (*vpqn.Node, error) {
	mu.Lock()
	defer mu.Unlock()
	if node == nil {
		return nil, errors.New("not started")
	}
	select {
	case <-node.LoggedOut: // removed or expired: the app asks the user to link again
		if cancel != nil {
			cancel()
			cancel = nil
		}
		node = nil
		return nil, vpqn.ErrLoggedOut
	default:
	}
	return node, nil
}

// DevicesJSON returns the device list as JSON.
func DevicesJSON(probe bool) (string, error) {
	n, err := get()
	if err != nil {
		return "", err
	}
	return asJSON(n.Devices(context.Background(), probe))
}

// DoctorJSON returns the assistant's findings as JSON.
func DoctorJSON() (string, error) {
	n, err := get()
	if err != nil {
		return "", err
	}
	return asJSON(n.Doctor(context.Background()))
}

func asJSON(v any, err error) (string, error) {
	if err != nil {
		return "", err
	}
	b, merr := json.Marshal(v)
	if merr != nil {
		return "", merr
	}
	return string(b), nil
}

// HealthJSON returns the connection health (for the badge) as JSON.
func HealthJSON() (string, error) {
	n, err := get()
	if err != nil {
		return "", err
	}
	return asJSON(n.Health(context.Background()))
}

// Heal re-binds and re-probes the connection. Call it from the app's
// connectivity callback (Wi-Fi to mobile data, airplane mode off) and on
// wake from doze; reason is a short label for the event log.
func Heal(reason string) error {
	if hasControlChar(reason) {
		return errors.New("vpqn: heal reason contains control character")
	}
	n, err := get()
	if err != nil {
		return err
	}
	return n.Heal(context.Background(), reason)
}

// ExitNodesJSON lists the exit nodes on offer as JSON. Using one is off by default.
func ExitNodesJSON() (string, error) {
	n, err := get()
	if err != nil {
		return "", err
	}
	return asJSON(n.ExitNodes(context.Background()))
}

// SetExitNode routes this app's internet traffic through the named exit
// node; "" turns it off.
func SetExitNode(nameOrID string) error {
	if hasControlChar(nameOrID) {
		return errors.New("vpqn: exit node name contains control character")
	}
	n, err := get()
	if err != nil {
		return err
	}
	_, err = n.SetExitNode(context.Background(), nameOrID)
	return err
}

// APIAddr is the loopback address of the local API.
func APIAddr() string {
	n, err := get()
	if err != nil {
		return ""
	}
	return n.APIAddr()
}

// SelfIP returns this node's authenticated VPQN IPv4 address (100.x.y.z) or "".
func SelfIP() string {
	n, err := get()
	if err != nil {
		return ""
	}
	return n.SelfIP()
}

// TunActive reports whether the running node is attached to an OS TUN fd.
func TunActive() bool {
	n, err := get()
	if err != nil {
		return false
	}
	return n.TunActive()
}

// TunName returns the OS TUN interface name (e.g. "tun0") when TunActive is true.
func TunName() string {
	n, err := get()
	if err != nil {
		return ""
	}
	return n.TunName()
}

// CrashLog sends Go's crash report (a panic or fatal error with its stack)
// to the file at path, for the whole process; "" turns it off. On Android a
// process's stderr goes nowhere, so without this a crash in the library
// leaves no reason. The app calls it once at launch with a stable private
// path it owns. Treat the file as sensitive: stacks can hold panic messages
// and source paths, so the app reviews it before sharing it.
func CrashLog(path string) error {
	if path == "" {
		return debug.SetCrashOutput(nil, debug.CrashOptions{})
	}
	if !filepath.IsAbs(path) || strings.TrimSpace(path) != path || len(path) > 4096 || hasControlChar(path) {
		return errors.New("crash log path must be absolute without control characters")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close() // SetCrashOutput keeps its own copy of the descriptor
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("crash log path must be a regular file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return errors.New("crash log path must not be hardlinked")
	}
	if err := f.Chmod(0o600); err != nil { // an existing file is made private too
		return err
	}
	return debug.SetCrashOutput(f, debug.CrashOptions{})
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// Forget wipes this device's network identity in dir (node key, saved
// coordinator, joined marker) so the next Start enrols again. The app calls
// it only on the user's explicit say-so: after ErrLoggedOut ("link this
// device again") or to retry a Leave whose wipe failed. It refuses while a
// node is running or joining.
func Forget(dir string) error {
	mu.Lock()
	defer mu.Unlock()
	if !filepath.IsAbs(dir) || strings.TrimSpace(dir) != dir || len(dir) > 4096 || hasControlChar(dir) || filepath.Clean(dir) == "/" {
		return errors.New("forget: dir must be the app's absolute node directory")
	}
	if node != nil || joining != nil {
		return errors.New("busy: stop the network first")
	}
	return vpqn.ForgetState(dir)
}

// Leave removes this device from the network for good (on unlink): it
// closes the node and wipes its network state. The app deletes its own data.
// If the wipe fails, the error says so and Forget(dir) retries it.
func Leave() error {
	mu.Lock()
	defer mu.Unlock()
	if node == nil {
		return errors.New("not started")
	}
	err := node.Leave()
	if cancel != nil {
		cancel()
		cancel = nil
	}
	node = nil
	return err
}

// PQCheckJSON opens a post-quantum TLS connection to another vpqn device
// (addr is "ip:port", the PQ port is 8443) and reports the handshake as JSON:
// {"pq":true,"handshake":"...","server_says":"..."}.
func PQCheckJSON(addr string) (string, error) {
	if addr == "" || strings.TrimSpace(addr) != addr || len(addr) > 261 {
		return "", errors.New("vpqn: invalid address")
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return "", errors.New("vpqn: control character in address")
		}
	}
	n, err := get()
	if err != nil {
		return "", err
	}
	ctx, c := context.WithTimeout(context.Background(), 10*time.Second)
	defer c()
	conn, err := n.DialPQ(ctx, addr, "")
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, _ := io.ReadAll(io.LimitReader(conn, 512))
	cs := conn.ConnectionState()
	return asJSON(map[string]any{"pq": vpqn.IsPQ(cs), "handshake": vpqn.Describe(cs), "server_says": strings.TrimSpace(string(line))}, nil)
}

// Stop disconnects (the device stays on the network and rejoins on the next
// Start). It also cancels a Start that is still joining.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if joining != nil {
		joining.stopped = true
		joining.cancel() // the attempt ends itself and frees the slot
	}
	if node != nil {
		node.Close()
		if cancel != nil {
			cancel()
			cancel = nil
		}
		node = nil
	}
}
