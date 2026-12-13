/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Pure-Java parser and formatter for Go mobile telemetry (DevicesJSON, HealthJSON,
 * DoctorJSON, PQCheckJSON, ExitNodesJSON), live status card summary, and PQ X25519MLKEM768
 * verification badge state.
 */
public final class VpqnStatusFormatter {
    private VpqnStatusFormatter() {}

    public static final long PQ_VALID_MS = 24L * 3600_000L;

    public static final class PqCheck {
        public final boolean pq;
        public final long atMs;
        public final String handshake;

        public PqCheck(boolean pq, long atMs, String handshake) {
            this.pq = pq;
            this.atMs = atMs;
            this.handshake = handshake == null ? "" : handshake;
        }
    }

    public static final class PeerRow {
        public final String name;
        public final String dnsName;
        public final String ip;
        public final String path;
        public final String relay;
        public final double latencyMs;
        public final boolean self;
        public final boolean online;
        public final boolean pqVerified;
        public final boolean exitNodeOffered;
        public final String publicKey;
        public final String probeAddr;

        public PeerRow(String name, String dnsName, String ip, String path, String relay,
                       double latencyMs, boolean self, boolean online, boolean pqVerified,
                       boolean exitNodeOffered, String publicKey, String probeAddr) {
            this.name = name;
            this.dnsName = dnsName;
            this.ip = ip;
            this.path = path;
            this.relay = relay;
            this.latencyMs = latencyMs;
            this.self = self;
            this.online = online;
            this.pqVerified = pqVerified;
            this.exitNodeOffered = exitNodeOffered;
            this.publicKey = publicKey;
            this.probeAddr = probeAddr;
        }

        public String transportLabel() {
            if (self) return "This device";
            if (!online || "offline".equals(path)) return "Offline";
            String lat = latencyMs > 0 ? (" · " + Math.max(1, Math.round(latencyMs)) + " ms") : "";
            if ("direct".equals(path)) return "P2P Direct" + lat;
            if ("relay".equals(path) || "peer-relay".equals(path)) {
                return (relay.isEmpty() ? "DERP Relay" : "DERP " + relay) + lat;
            }
            return "Online" + lat;
        }

        public String pqBadgeLabel() {
            return pqVerified ? "PQ X25519MLKEM768" : "Encrypted";
        }
    }

    public static final class HealthCard {
        public final String stateLabel;
        public final String transportSummary;
        public final String pqBadge;
        public final int peersOnline;
        public final int pqPeers;
        public final int totalPeers;
        public final String homeRelay;
        public final String exitNode;
        public final String warning;

        public HealthCard(String stateLabel, String transportSummary, String pqBadge,
                          int peersOnline, int pqPeers, int totalPeers,
                          String homeRelay, String exitNode, String warning) {
            this.stateLabel = stateLabel;
            this.transportSummary = transportSummary;
            this.pqBadge = pqBadge;
            this.peersOnline = peersOnline;
            this.pqPeers = pqPeers;
            this.totalPeers = totalPeers;
            this.homeRelay = homeRelay;
            this.exitNode = exitNode;
            this.warning = warning;
        }
    }

    public static PqCheck parsePqCheck(String json, long nowMs) {
        if (json == null || json.trim().isEmpty()) return new PqCheck(false, nowMs, "");
        try {
            Map<String, Object> m = Json.parseObject(json);
            if (m.containsKey("error")) return new PqCheck(false, nowMs, Json.str(m, "error", ""));
            return new PqCheck(Json.bool(m, "pq", false), nowMs, Json.str(m, "handshake", ""));
        } catch (RuntimeException e) {
            return new PqCheck(false, nowMs, "");
        }
    }

    public static boolean isPqVerified(Map<String, Object> d, Map<String, PqCheck> cache, long nowMs) {
        String enc = Json.str(d, "encryption", "").toLowerCase(Locale.ROOT);
        if ("post-quantum".equals(enc)) return true;
        if ("classical".equals(enc)) return false;
        String key = peerKey(d);
        if (key.isEmpty() || cache == null) return false;
        PqCheck p = cache.get(key);
        return p != null && p.pq && p.atMs <= nowMs && (nowMs - p.atMs) < PQ_VALID_MS;
    }

    public static String peerKey(Map<String, Object> d) {
        String k = Json.str(d, "node_key", "");
        return k.isEmpty() ? Json.str(d, "public_key", "") : k;
    }

    @SuppressWarnings("unchecked")
    public static List<PeerRow> parsePeers(String devicesJson, Map<String, PqCheck> pqCache, long nowMs) {
        List<PeerRow> out = new ArrayList<>();
        if (devicesJson == null || devicesJson.trim().isEmpty() || "null".equals(devicesJson.trim())) {
            return out;
        }
        Object parsed;
        try { parsed = Json.parse(devicesJson); } catch (RuntimeException e) { return out; }
        if (!(parsed instanceof List)) return out;

        for (Object item : (List<?>) parsed) {
            if (!(item instanceof Map)) continue;
            Map<String, Object> d = (Map<String, Object>) item;
            String kind = Json.str(d, "kind", "");
            boolean self = "self".equals(kind);
            boolean online = self || Json.bool(d, "online", false);
            String ip = firstIpv4OrAny(d.get("ips"));
            String probeAddr = ip.isEmpty() ? "" : ((ip.contains(":") ? "[" + ip + "]" : ip) + ":8443");
            out.add(new PeerRow(
                    Json.str(d, "name", "peer"),
                    Json.str(d, "dns_name", ""),
                    ip,
                    Json.str(d, "path", ""),
                    Json.str(d, "relay", ""),
                    Json.dbl(d, "latency_ms", 0.0),
                    self,
                    online,
                    isPqVerified(d, pqCache, nowMs),
                    Json.bool(d, "exit_node_offered", false),
                    peerKey(d),
                    probeAddr));
        }
        out.sort((a, b) -> {
            if (a.self != b.self) return a.self ? -1 : 1;
            if (a.online != b.online) return a.online ? -1 : 1;
            return a.name.compareToIgnoreCase(b.name);
        });
        return out;
    }

    public static HealthCard summarize(String healthJson, List<PeerRow> peers, boolean tunActive, boolean yielded) {
        String relay = "";
        String exitNode = "";
        String why = "";
        int hOnline = -1;
        if (healthJson != null && !healthJson.trim().isEmpty()) {
            try {
                Map<String, Object> h = Json.parseObject(healthJson);
                relay = Json.str(h, "home_relay", "");
                exitNode = Json.str(h, "exit_node", "");
                why = Json.str(h, "why", "");
                long po = Json.num(h, "peers_online", -1L);
                if (po >= 0) hOnline = (int) po;
            } catch (RuntimeException ignored) { }
        }
        int pqCount = 0;
        int directCount = 0;
        int relayCount = 0;
        int onlineCount = 0;
        for (PeerRow p : peers) {
            if (p.online) onlineCount++;
            if (p.pqVerified) pqCount++;
            if (!p.self && p.online) {
                if ("direct".equals(p.path)) directCount++;
                else if ("relay".equals(p.path) || "peer-relay".equals(p.path)) relayCount++;
            }
        }
        if (hOnline >= 0 && peers.isEmpty()) onlineCount = hOnline;

        String state = tunActive ? "Connected (TUN)" : yielded ? "Yielded (Userspace)" : (!peers.isEmpty() ? "Userspace Mesh" : "Disconnected");
        String transport;
        if (directCount > 0 && relayCount == 0) {
            transport = "P2P Direct (" + directCount + " peer" + (directCount == 1 ? "" : "s") + ")";
        } else if (directCount > 0) {
            transport = "P2P (" + directCount + ") + DERP (" + relayCount + (relay.isEmpty() ? ")" : " " + relay + ")");
        } else if (relayCount > 0 || !relay.isEmpty()) {
            transport = "DERP Relay" + (relay.isEmpty() ? "" : " · " + relay);
        } else {
            transport = tunActive ? "Tunnel Ready" : "Idle";
        }
        String pqBadge = pqCount > 0
                ? ("PQ X25519MLKEM768 (" + pqCount + "/" + peers.size() + ")")
                : "X25519MLKEM768 Ready";

        return new HealthCard(state, transport, pqBadge, onlineCount, pqCount, peers.size(), relay, exitNode, why);
    }

    public static Map<String, PqCheck> parseCache(String json) {
        Map<String, PqCheck> out = new LinkedHashMap<>();
        if (json == null || json.trim().isEmpty()) return out;
        try {
            Map<String, Object> m = Json.parseObject(json);
            for (Map.Entry<String, Object> e : m.entrySet()) {
                if (!(e.getValue() instanceof Map)) continue;
                @SuppressWarnings("unchecked")
                Map<String, Object> v = (Map<String, Object>) e.getValue();
                out.put(e.getKey(), new PqCheck(Json.bool(v, "pq", false), Json.num(v, "at", 0L), Json.str(v, "handshake", "")));
            }
        } catch (RuntimeException ignored) { }
        return out;
    }

    public static String serializeCache(Map<String, PqCheck> cache) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (cache != null) {
            for (Map.Entry<String, PqCheck> e : cache.entrySet()) {
                m.put(e.getKey(), Json.map("pq", e.getValue().pq, "at", e.getValue().atMs, "handshake", e.getValue().handshake));
            }
        }
        return Json.write(m);
    }

    private static String firstIpv4OrAny(Object ipsObj) {
        if (!(ipsObj instanceof List)) return "";
        String firstV6 = "";
        for (Object o : (List<?>) ipsObj) {
            String s = String.valueOf(o).trim();
            if (s.matches("[0-9.]+")) return s;
            if (firstV6.isEmpty() && s.contains(":")) firstV6 = s;
        }
        return firstV6;
    }
}
