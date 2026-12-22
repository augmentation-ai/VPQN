// Package vpqn lists mesh devices, diagnoses connectivity, adds post-quantum
// TLS over WireGuard and maintains a tamper-evident event log.
package vpqn

import (
	"context"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

// Device is one machine on the user's network as reported by the client.
type Device struct {
	Name       string     `json:"name"`
	DNSName    string     `json:"dns_name,omitempty"`
	IPs        []string   `json:"ips"`
	OS         string     `json:"os,omitempty"`
	Owner      string     `json:"owner,omitempty"` // login name, or "" for tagged devices
	Tags       []string   `json:"tags,omitempty"`
	Kind       string     `json:"kind"` // self, tv, home, team, app, personal
	Online     bool       `json:"online"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	KeyExpiry  *time.Time `json:"key_expiry,omitempty"`
	Path       string     `json:"path"` // direct, relay, peer-relay, idle, offline, self
	Endpoint   string     `json:"endpoint,omitempty"`
	Relay      string     `json:"relay,omitempty"`
	LatencyMS  float64    `json:"latency_ms,omitempty"`
	ExitNode   bool       `json:"exit_node_offered,omitempty"`
	Routes     []string   `json:"routes,omitempty"`
	Reachable  bool       `json:"reachable"`  // the policy lets this node send to it and it answered
	PublicKey  string     `json:"public_key"` // short display form; use NodeKey to identify a device
	NodeKey    string     `json:"node_key"`   // full WireGuard node public key
	ProbeError string     `json:"probe_error,omitempty"`
	// Encryption of the live WireGuard session, read from the session itself
	// (never assumed): "post-quantum" (hybrid ML-KEM-768 + X25519 handshake),
	// "classical" (plain WireGuard; the peer runs an older client) or
	// "no-session" (no traffic yet; a probe creates one).
	Encryption string `json:"encryption"`
	Protocol   string `json:"wg_protocol,omitempty"`
}

// EncryptionOf maps a WireGuard session protocol to the badge.
func EncryptionOf(protocol string) string {
	switch protocol {
	case ipnstate.ProtocolWireGuardV1TSPQHybridV1:
		return "post-quantum"
	case "":
		return "no-session"
	default:
		return "classical"
	}
}

// Pinger is the part of the local API Devices needs to probe a path.
type Pinger interface {
	Ping(ctx context.Context, ip netip.Addr, pingtype tailcfg.PingType) (*ipnstate.PingResult, error)
}

// Devices builds the device list from a status snapshot. When p is non-nil,
// each online peer is probed once (disco ping, which measures the real path:
// direct, peer relay or the configured DERP relay).
func Devices(ctx context.Context, st *ipnstate.Status, p Pinger) []Device {
	var out []Device
	if st == nil {
		return out
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if st.Self != nil {
		d := fromPeer(st, st.Self)
		d.Kind, d.Path, d.Reachable = "self", "self", true
		out = append(out, d)
	}
	keys := st.Peers()
	for _, k := range keys {
		ps := st.Peer[k]
		if ps == nil {
			continue
		}
		d := fromPeer(st, ps)
		switch {
		case !ps.Online:
			d.Path = "offline"
		case ps.CurAddr != "":
			d.Path, d.Endpoint = "direct", ps.CurAddr
		case ps.PeerRelay != "":
			d.Path, d.Endpoint = "peer-relay", ps.PeerRelay
		case ps.Relay != "":
			d.Path = "relay"
		default:
			d.Path = "idle"
		}
		if p != nil && ps.Online && len(ps.TailscaleIPs) > 0 && ps.TailscaleIPs[0].IsValid() {
			pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			r, err := p.Ping(pctx, ps.TailscaleIPs[0], tailcfg.PingDisco)
			cancel()
			switch {
			case err != nil:
				d.ProbeError = err.Error()
			case r == nil:
				d.ProbeError = "empty ping result"
			case r.Err != "":
				d.ProbeError = r.Err
			default:
				d.Reachable = true
				latMS := r.LatencySeconds * 1000
				if math.IsNaN(latMS) || math.IsInf(latMS, 0) || latMS < 0 {
					latMS = 0
				}
				d.LatencyMS = latMS
				if d.Encryption == "no-session" {
					// A disco ping measures the path but never creates a
					// WireGuard session; a TSMP ping goes through WireGuard, so
					// the badge can then be read from a real session.
					tctx, tcancel := context.WithTimeout(ctx, 4*time.Second)
					p.Ping(tctx, ps.TailscaleIPs[0], tailcfg.PingTSMP)
					tcancel()
				}
				switch {
				case r.Endpoint != "":
					d.Path, d.Endpoint = "direct", r.Endpoint
				case r.PeerRelay != "":
					d.Path, d.Endpoint = "peer-relay", r.PeerRelay
				case r.DERPRegionID != 0:
					d.Path, d.Relay = "relay", r.DERPRegionCode
				}
			}
		}
		out = append(out, d)
	}
	start := 0
	if st.Self != nil {
		start = 1
	}
	if len(out) > start+1 {
		sort.SliceStable(out[start:], func(i, j int) bool { return out[start+i].Name < out[start+j].Name })
	}
	return out
}

func fromPeer(st *ipnstate.Status, ps *ipnstate.PeerStatus) Device {
	if ps == nil {
		return Device{}
	}
	d := Device{
		Name:      ps.HostName,
		DNSName:   strings.TrimSuffix(ps.DNSName, "."),
		OS:        ps.OS,
		Online:    ps.Online,
		KeyExpiry: ps.KeyExpiry,
		Relay:     ps.Relay,
		ExitNode:  ps.ExitNodeOption,
		PublicKey: ps.PublicKey.ShortString(),
		NodeKey:   ps.PublicKey.String(),
		Protocol:  ps.Protocol,
	}
	d.Encryption = EncryptionOf(ps.Protocol)
	if !ps.Online && !ps.LastSeen.IsZero() {
		t := ps.LastSeen
		d.LastSeen = &t
	}
	for _, ip := range ps.TailscaleIPs {
		if ip.IsValid() {
			d.IPs = append(d.IPs, ip.String())
		}
	}
	if ps.Tags != nil {
		d.Tags = ps.Tags.AsSlice()
	}
	if ps.PrimaryRoutes != nil {
		for _, r := range ps.PrimaryRoutes.All() {
			if r.IsValid() {
				d.Routes = append(d.Routes, r.String())
			}
		}
	}
	if len(d.Tags) == 0 && st != nil {
		if u, ok := st.User[ps.UserID]; ok {
			d.Owner = u.LoginName
		}
	}
	d.Kind = kindOf(d.Tags)
	return d
}

func kindOf(tags []string) string {
	for _, t := range tags {
		switch t {
		case "tag:tv":
			return "tv"
		case "tag:home":
			return "home"
		case "tag:team":
			return "team"
		case "tag:app":
			return "app"
		case "tag:exit":
			return "exit" // a device the owner set up to carry internet traffic (exit node)
		}
	}
	if len(tags) > 0 {
		return "tagged"
	}
	return "personal"
}
