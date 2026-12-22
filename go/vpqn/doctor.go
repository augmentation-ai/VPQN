package vpqn

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"
)

// Finding is one thing the diagnostic client reports: what is
// wrong, why it matters, and the exact fix. Rules are deterministic; no model.
type Finding struct {
	Severity string `json:"severity"` // info, warn, risk
	Code     string `json:"code"`
	Device   string `json:"device,omitempty"`
	Says     string `json:"says"`
	Fix      string `json:"fix,omitempty"`
}

// DoctorInput is everything the rules look at.
type DoctorInput struct {
	Status  *ipnstate.Status
	Devices []Device
	Known   map[string]bool // public keys seen before (from the event log); nil = first run
	Now     time.Time
}

// Doctor explains connectivity and flags risky devices.
func Doctor(in DoctorInput) []Finding {
	var f []Finding
	add := func(sev, code, dev, says, fix string) {
		f = append(f, Finding{Severity: sev, Code: code, Device: dev, Says: says, Fix: fix})
	}
	st := in.Status
	if st == nil {
		return []Finding{{Severity: "risk", Code: "no-status", Says: "The network service is not running on this device.", Fix: "Start the VPQN client on this device."}}
	}
	if st.BackendState != "Running" {
		add("risk", "not-running", "", fmt.Sprintf("This device is not connected to your network (state %s).", st.BackendState),
			"Reconnect the client and check that your coordinator is reachable.")
	}
	for _, h := range st.Health {
		add("warn", "health", "", h, "")
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	relayOnly := 0
	peerCount := 0
	for _, d := range in.Devices {
		if d.Kind == "self" {
			continue
		}
		peerCount++
		switch {
		case !d.Online && d.LastSeen != nil && !d.LastSeen.IsZero():
			ago := now.Sub(*d.LastSeen).Round(time.Minute)
			if ago < 0 {
				ago = 0
			}
			add("info", "offline", d.Name, fmt.Sprintf("%s is offline, last seen %s ago.", d.Name, ago),
				fmt.Sprintf("Turn %s on and make sure VPQN or Tailscale is running on it.", d.Name))
		case d.Online && d.ProbeError != "":
			add("warn", "unreachable", d.Name, fmt.Sprintf("%s is online but did not answer: %s.", d.Name, d.ProbeError),
				"The sharing rules may not allow this device to reach it, or its firewall drops the traffic. Check the group policy on your coordinator.")
		case d.Path == "relay":
			relayOnly++
			add("info", "relayed", d.Name, fmt.Sprintf("%s is reached through your relay %s, not directly. It works, but it is slower.", d.Name, d.Relay),
				"Allow outgoing UDP on this network (most home routers do); on strict networks this is expected.")
		}
		if d.KeyExpiry != nil && !d.KeyExpiry.IsZero() {
			left := d.KeyExpiry.Sub(now)
			if left < 0 {
				add("risk", "key-expired", d.Name, d.Name+"'s sign-in has expired; it can no longer connect.", "Sign in again on "+d.Name+".")
			} else if left < 72*time.Hour {
				add("warn", "key-expiring", d.Name, fmt.Sprintf("%s's sign-in expires in %s.", d.Name, left.Round(time.Hour)), "Sign in again on "+d.Name+" before it expires.")
			}
		}
		if d.Online && d.Encryption == "classical" {
			add("warn", "classical-encryption", d.Name, d.Name+" is encrypted, but not post-quantum: it runs an older network client.",
				"Update the network client on "+d.Name+"; current clients use a hybrid post-quantum handshake on their own.")
		}
		if d.ExitNode && d.Kind != "home" && d.Kind != "exit" {
			add("risk", "unexpected-exit-node", d.Name, d.Name+" offers to carry other devices' internet traffic (exit node) but is not a home device.",
				"If you did not set this up, remove the device from your network.")
		}
		if len(d.Routes) > 0 && d.Kind != "home" {
			add("risk", "unexpected-routes", d.Name, fmt.Sprintf("%s routes other networks (%s) into yours.", d.Name, strings.Join(d.Routes, ", ")),
				"Only home devices should do this. Remove the routes or the device.")
		}
		if in.Known != nil && !in.Known[d.PublicKey] {
			add("warn", "new-device", d.Name, d.Name+" joined your network since the last check.", "If you do not recognise it, remove it from your coordinator.")
		}
	}
	if peerCount > 0 && relayOnly == peerCount {
		add("warn", "all-relayed", "", "Every device is reached through the relay: this network probably blocks UDP.",
			"Nothing to do for it to work. For speed, use another network or allow outgoing UDP.")
	}
	if len(f) == 0 {
		add("info", "ok", "", "Everything looks good: every online device is reachable.", "")
	}
	sort.SliceStable(f, func(i, j int) bool { return rank(f[i].Severity) > rank(f[j].Severity) })
	return f
}

func rank(s string) int {
	switch s {
	case "risk":
		return 2
	case "warn":
		return 1
	}
	return 0
}
