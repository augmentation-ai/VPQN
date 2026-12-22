package vpqn

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"math"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

func TestW2_VPQN_W2_02_NodeFetchNilPanicTempSymlinkAndLoadToken(t *testing.T) {
	// 1. POST /v1/fetch must return clean HTTP 500 JSON error on malformed http:// URL (never panic).
	n := &Node{
		cfg:   Config{APIAddr: "127.0.0.1:0", Dir: t.TempDir()},
		token: "test-tok",
		srv:   new(tsnet.Server),
	}
	if err := n.serveAPI(); err != nil {
		t.Fatalf("serveAPI: %v", err)
	}
	defer n.api.Close()

	req, err := http.NewRequest("POST", "http://"+n.api.Addr().String()+"/v1/fetch", strings.NewReader("http://[::1"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+"test-tok")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("POST /v1/fetch crashed/dropped connection on malformed URL (likely nil-req panic): %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(string(body), "error") {
		t.Fatalf("expected HTTP 500 JSON error, got status=%d body=%q", resp.StatusCode, string(body))
	}

	// 2. saveControl and markJoined must not clobber symlinks planted at .tmp paths.
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("PRESERVE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "control.url.tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, joinedFile+".tmp")); err != nil {
		t.Fatal(err)
	}
	if err := saveControl(dir, "https://control.example.invalid"); err != nil {
		t.Fatalf("saveControl: %v", err)
	}
	if err := markJoined(dir); err != nil {
		t.Fatalf("markJoined: %v", err)
	}
	got, err := os.ReadFile(victim)
	if err != nil || string(got) != "PRESERVE" {
		t.Fatalf("symlink victim modified: got=%q err=%v", string(got), err)
	}

	// 3. loadToken must refuse reading a symlink and readControl must refuse a symlink.
	symDir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("stolen-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symTok := filepath.Join(symDir, "api.token")
	if err := os.Symlink(secret, symTok); err != nil {
		t.Fatal(err)
	}
	if _, err := loadToken(symTok); err == nil {
		t.Fatalf("loadToken must refuse symlink path")
	}
	if err := os.Symlink(secret, filepath.Join(symDir, "control.url")); err != nil {
		t.Fatal(err)
	}
	if _, err := readControl(symDir); err == nil {
		t.Fatalf("readControl must refuse symlink path")
	}
}

func TestW2_VPQN_W2_04_HealPolicyBackoffOverflow(t *testing.T) {
	p := &healPolicy{base: time.Duration(math.MaxInt64/2 + 100), max: time.Duration(math.MaxInt64)}
	now := time.Unix(0, 0)
	if p.observe(false, now) {
		t.Fatalf("first bad sample should not heal")
	}
	if !p.observe(false, now.Add(time.Second)) {
		t.Fatalf("second bad sample should heal")
	}
	// Advance past initial wait so first doubling overflows naive p.wait*2 negative.
	later := now.Add(p.wait + 2*time.Second)
	if !p.observe(false, later) {
		t.Fatalf("should heal once initial wait elapsed")
	}
	if p.wait <= 0 {
		t.Fatalf("healPolicy wait overflowed non-positive: %v", p.wait)
	}
	if p.wait > p.max {
		t.Fatalf("healPolicy wait exceeded max: %v > %v", p.wait, p.max)
	}
	// Immediate next sample must be suppressed by positive backoff.
	if p.observe(false, later.Add(time.Millisecond)) {
		t.Fatalf("healPolicy allowed tight spin immediately after heal (wait=%v)", p.wait)
	}
}

func TestW2_VPQN_W2_07_NewNodeCertCSPRNGSerial(t *testing.T) {
	c1, err := NewNodeCert("node-a.vpqn.local")
	if err != nil {
		t.Fatalf("NewNodeCert 1: %v", err)
	}
	x1, err := x509.ParseCertificate(c1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if x1.SerialNumber.Sign() <= 0 {
		t.Fatalf("serial must be positive, got %v", x1.SerialNumber)
	}
	// A 128-bit random serial should exceed 64 bits with probability > 1 - 2^-64;
	// verify across 4 certs that at least one exceeds int64 max (timestamps never do).
	var over64 int
	seen := make(map[string]struct{})
	for i := 0; i < 4; i++ {
		c, err := NewNodeCert("node-b.vpqn.local")
		if err != nil {
			t.Fatal(err)
		}
		x, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if x.SerialNumber.Sign() <= 0 {
			t.Fatalf("cert %d serial not positive: %v", i, x.SerialNumber)
		}
		if x.SerialNumber.BitLen() > 64 {
			over64++
		}
		k := x.SerialNumber.String()
		if _, dup := seen[k]; dup {
			t.Fatalf("duplicate serial generated: %s", k)
		}
		seen[k] = struct{}{}
	}
	if over64 == 0 {
		t.Fatalf("expected 128-bit CSPRNG serials (BitLen > 64), got 0/4 > 64 bits (likely UnixNano)")
	}
}

func TestW2_FuzzSupervisorAndNodeProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(2026122202))
	checks := 0
	const total = 500
	states := []string{"Running", "Starting", "NeedsLogin", "Stopped", "NoState", ""}
	for i := 0; i < total; i++ {
		switch i % 3 {
		case 0:
			// healPolicy monotonicity and non-negative wait.
			base := time.Duration(rng.Int63n(int64(time.Hour))+1) * time.Nanosecond
			if rng.Intn(8) == 0 {
				base = time.Duration(math.MaxInt64/2 + rng.Int63n(1000))
			}
			maxD := time.Duration(math.MaxInt64)
			if rng.Intn(2) == 0 {
				maxD = base * time.Duration(rng.Intn(8)+1)
				if maxD < base {
					maxD = math.MaxInt64
				}
			}
			hp := &healPolicy{base: base, max: maxD}
			now := time.Unix(1_700_000_000, 0)
			for step := 0; step < 12; step++ {
				healthy := rng.Intn(5) == 0
				now = now.Add(time.Duration(rng.Int63n(int64(10 * time.Minute))))
				_ = hp.observe(healthy, now)
				if hp.wait < 0 {
					t.Fatalf("negative wait: %v (base=%v max=%v)", hp.wait, base, maxD)
				}
				if hp.wait > hp.max && hp.max > 0 {
					t.Fatalf("wait > max: %v > %v", hp.wait, hp.max)
				}
			}
		case 1:
			// HealthOf never panics across nil/partial statuses.
			var st *ipnstate.Status
			if rng.Intn(6) != 0 {
				st = &ipnstate.Status{BackendState: states[rng.Intn(len(states))]}
				if rng.Intn(2) == 0 {
					st.Self = &ipnstate.PeerStatus{Online: rng.Intn(2) == 0}
				}
			}
			_ = HealthOf(st)
		case 2:
			// savedControlFromState handles malformed/conflicting JSON cleanly.
			dir := t.TempDir()
			tsDir := filepath.Join(dir, "tsnet")
			if err := os.MkdirAll(tsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			var payload []byte
			switch rng.Intn(3) {
			case 0:
				payload = []byte("{bad-json")
			case 1:
				m := map[string][]byte{
					"_profiles": []byte(`{"p1":{"ControlURL":"https://a.example"},"p2":{"ControlURL":"https://b.example"}}`),
				}
				payload, _ = json.Marshal(m)
			case 2:
				m := map[string][]byte{
					"profile-1": []byte(`{"ControlURL":"https://one.example/"}`),
				}
				payload, _ = json.Marshal(m)
			}
			_ = os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), payload, 0o600)
			_, _ = savedControlFromState(dir)
		}
		checks++
	}
	t.Logf("VPQN_W2_CHECKS=%d", checks)
}
