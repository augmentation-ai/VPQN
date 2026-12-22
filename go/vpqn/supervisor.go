package vpqn

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

// Health is the one-screen state of this node's connection, for the app's
// badge and for API clients. Paths that already exist keep working while the
// coordinator is down, so "control" being false alone is not unhealthy.
type Health struct {
	Healthy        bool       `json:"healthy"`
	State          string     `json:"state"`             // Running, NeedsLogin, Stopped, ...
	Control        bool       `json:"control_connected"` // connected to the coordinator right now
	HomeRelay      string     `json:"home_relay"`        // relay region this node is homed on ("" = none reachable)
	PeersOnline    int        `json:"peers_online"`
	DirectPeers    int        `json:"direct_peers"`
	RelayedPeers   int        `json:"relayed_peers"`
	PQPeers        int        `json:"pq_peers"`
	ConnectionMode string     `json:"connection_mode"` // direct, relayed, connected, connecting, disconnected
	StatusPill     string     `json:"status_pill"`     // live user-facing status pill backed by real telemetry
	Warnings       []string   `json:"warnings,omitempty"`
	ExitNode       string     `json:"exit_node,omitempty"` // name of the exit node in use, "" = off
	Heals          int        `json:"heals"`
	LastHeal       *time.Time `json:"last_heal,omitempty"`
	LastHealReason string     `json:"last_heal_reason,omitempty"`
	Why            string     `json:"why,omitempty"` // first reason it is not healthy
}

// HealthOf judges a status snapshot. Pure, so it is unit-tested without a network.
func HealthOf(st *ipnstate.Status) Health {
	h := Health{
		ConnectionMode: "disconnected",
		StatusPill:     "VPQN · Disconnected",
	}
	if st == nil {
		h.Why = "no status"
		return h
	}
	h.State = st.BackendState
	h.Warnings = st.Health
	if st.Self != nil {
		h.Control = st.Self.Online
		h.HomeRelay = st.Self.Relay
	}
	directPQ := 0
	activeRelay := ""
	for _, k := range st.Peers() {
		p := st.Peer[k]
		if p == nil {
			continue
		}
		if p.Online {
			h.PeersOnline++
			pq := EncryptionOf(p.Protocol) == "post-quantum"
			if pq {
				h.PQPeers++
			}
			switch {
			case p.CurAddr != "":
				h.DirectPeers++
				if pq {
					directPQ++
				}
			case p.PeerRelay != "" || p.Relay != "":
				h.RelayedPeers++
				if activeRelay == "" && p.Relay != "" {
					activeRelay = p.Relay
				}
			}
		}
		if p.ExitNode {
			h.ExitNode = shortName(p)
		}
	}
	switch {
	case h.State != "Running":
		h.Why = "not running (" + h.State + ")"
		if h.State == "Starting" {
			h.ConnectionMode = "connecting"
			h.StatusPill = "VPQN · Connecting…"
		}
	case h.HomeRelay == "":
		h.Why = "no relay reachable"
	default:
		h.Healthy = true
		switch {
		case h.DirectPeers > 0:
			h.ConnectionMode = "direct"
			if directPQ > 0 {
				h.StatusPill = "VPQN · Direct P2P (Post-Quantum)"
			} else {
				h.StatusPill = "VPQN · Direct P2P (Encrypted)"
			}
		case h.RelayedPeers > 0:
			h.ConnectionMode = "relayed"
			derp := activeRelay
			if derp == "" {
				derp = h.HomeRelay
			}
			if derp != "" {
				h.StatusPill = "VPQN · Relayed (" + derp + ")"
			} else {
				h.StatusPill = "VPQN · Relayed"
			}
		default:
			h.ConnectionMode = "connected"
			h.StatusPill = "VPQN · Connected"
		}
	}
	return h
}

// Health returns the current connection health.
func (n *Node) Health(ctx context.Context) (Health, error) {
	if n == nil || n.lc == nil {
		return Health{Why: "node not initialized"}, errors.New("vpqn: node not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	st, err := n.lc.Status(ctx)
	if err != nil {
		return Health{Why: err.Error()}, err
	}
	h := HealthOf(st)
	n.mu.Lock()
	h.Heals, h.LastHealReason = n.heals, n.lastHealReason
	if !n.lastHeal.IsZero() {
		t := n.lastHeal
		h.LastHeal = &t
	}
	n.mu.Unlock()
	return h, nil
}

// Heal re-binds the UDP sockets and re-probes NAT and relays. Apps call it
// when the OS reports a network change or a wake from sleep; the supervisor
// calls it on its own when the node looks stuck. It never re-enrols and never
// touches keys.
func (n *Node) Heal(ctx context.Context, reason string) error {
	if n == nil || n.lc == nil {
		return errors.New("vpqn: node not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	err := errors.Join(n.lc.DebugAction(ctx, "rebind"), n.lc.DebugAction(ctx, "restun"))
	n.mu.Lock()
	n.heals++
	n.lastHeal, n.lastHealReason = time.Now(), reason
	n.mu.Unlock()
	data := map[string]string{"reason": reason}
	if err != nil {
		data["error"] = err.Error()
	}
	n.Log.Append(Event{Kind: "heal", Data: data})
	return err
}

// healPolicy decides, from consecutive unhealthy checks and the time since the
// last heal, whether to heal now. Backoff doubles from base to max so a node
// that cannot be fixed (no network at all) does not spin.
type healPolicy struct {
	base, max time.Duration
	bad       int           // consecutive unhealthy checks
	wait      time.Duration // current backoff
	last      time.Time
	healed    bool // healed at least once in this unhealthy episode
}

func (p *healPolicy) observe(healthy bool, now time.Time) bool {
	if p == nil {
		return false
	}
	if healthy {
		p.bad, p.wait, p.healed = 0, 0, false
		return false
	}
	p.bad++
	if p.bad < 2 { // one bad sample can be a blip
		return false
	}
	if p.wait == 0 {
		base := p.base
		if base <= 0 {
			base = time.Second
		}
		p.wait = base
	}
	if p.max > 0 && p.wait > p.max {
		p.wait = p.max
	}
	if p.healed && now.Before(p.last) {
		p.last = now
		return false
	}
	if p.healed && now.Sub(p.last) < p.wait {
		return false
	}
	if p.healed {
		maxWait := p.max
		if maxWait <= 0 {
			maxWait = p.wait
		}
		if p.wait >= maxWait/2 {
			p.wait = maxWait
		} else {
			p.wait *= 2
		}
	}
	p.last, p.healed = now, true
	return true
}

// wakeThreshold returns 3*every clamped at math.MaxInt64 to prevent duration overflow.
func wakeThreshold(every time.Duration) time.Duration {
	if every <= 0 {
		return 0
	}
	if every > math.MaxInt64/3 {
		return math.MaxInt64
	}
	return 3 * every
}

// supervise keeps the connection up: it heals when the node is stuck, and
// right after a wake from sleep (a tick that arrives far too late).
func (n *Node) supervise(ctx context.Context) {
	if n == nil || n.cfg.SuperviseEvery <= 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	every := n.cfg.SuperviseEvery
	threshold := wakeThreshold(every)
	t := time.NewTicker(every)
	defer t.Stop()
	p := &healPolicy{base: 10 * time.Second, max: 5 * time.Minute}
	prev := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if gap := now.Sub(prev); gap > threshold {
				n.Heal(ctx, fmt.Sprintf("wake: %s without a check", gap.Round(time.Second)))
			}
			prev = now
			h, _ := n.Health(ctx)
			if p.observe(h.Healthy, now) {
				n.Heal(ctx, "unhealthy: "+h.Why)
			}
		}
	}
}

// ExitNode is a device that can carry this node's internet traffic.
type ExitNode struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Online     bool   `json:"online"`
	Encryption string `json:"encryption"`
	InUse      bool   `json:"in_use"`
}

// ExitNodes lists the exit nodes the network offers this node. Using one is
// off by default; the user picks it.
func (n *Node) ExitNodes(ctx context.Context) ([]ExitNode, error) {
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
	out := []ExitNode{}
	if st == nil {
		return out, nil
	}
	for _, p := range st.Peer {
		if p == nil || !p.ExitNodeOption {
			continue
		}
		out = append(out, ExitNode{ID: string(p.ID), Name: shortName(p), Online: p.Online,
			Encryption: EncryptionOf(p.Protocol), InUse: p.ExitNode})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// SetExitNode sends this node's internet traffic through the exit node with
// the given id or name; "" turns it off. Only nodes the network offers as exit
// nodes are accepted.
func (n *Node) SetExitNode(ctx context.Context, idOrName string) (string, error) {
	if idOrName != "" {
		if len(idOrName) > 255 || strings.TrimSpace(idOrName) != idOrName {
			return "", errors.New("vpqn: invalid exit node identifier")
		}
		for i := 0; i < len(idOrName); i++ {
			if idOrName[i] < 0x20 || idOrName[i] == 0x7f {
				return "", errors.New("vpqn: invalid exit node identifier")
			}
		}
	}
	if n == nil || n.lc == nil {
		return "", errors.New("vpqn: node not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var id tailcfg.StableNodeID
	name := ""
	if idOrName != "" {
		opts, err := n.ExitNodes(ctx)
		if err != nil {
			return "", err
		}
		for _, o := range opts {
			if o.ID == idOrName || o.Name == idOrName {
				id, name = tailcfg.StableNodeID(o.ID), o.Name
			}
		}
		if id == "" {
			return "", fmt.Errorf("%q is not an exit node on this network", idOrName)
		}
	}
	_, err := n.lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:         ipn.Prefs{ExitNodeID: id},
		ExitNodeIDSet: true,
		ExitNodeIPSet: true, // clear any IP-based choice
	})
	if err != nil {
		return "", err
	}
	if name == "" {
		n.Log.Append(Event{Kind: "exit-node-off"})
	} else {
		n.Log.Append(Event{Kind: "exit-node-on", Device: name})
	}
	return name, nil
}

// Proxy starts (once) a loopback SOCKS5 proxy whose traffic goes over the
// network, through the exit node when one is picked. Off until asked for.
func (n *Node) Proxy() (addr, user, pass string, err error) {
	if n == nil || n.srv == nil {
		return "", "", "", errors.New("vpqn: node not initialized")
	}
	addr, pass, _, err = n.srv.Loopback()
	if err == nil {
		n.mu.Lock()
		first := !n.proxyOn
		n.proxyOn = true
		n.mu.Unlock()
		if first {
			n.Log.Append(Event{Kind: "proxy-on", Data: map[string]string{"addr": addr}})
		}
	}
	return addr, "tsnet", pass, err
}

func shortName(p *ipnstate.PeerStatus) string {
	if p == nil {
		return ""
	}
	if p.HostName != "" {
		return p.HostName
	}
	return p.DNSName
}
