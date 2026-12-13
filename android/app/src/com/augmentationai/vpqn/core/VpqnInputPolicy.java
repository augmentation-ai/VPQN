/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn.core;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Validates coordinator URLs, pre-auth keys, device names, Split-DNS config, and
 * parses QR / invite paste payloads (vpqn://enroll?..., JSON, or key=value lines).
 * Contains zero hardcoded internal domains, IPs, or secrets.
 */
public final class VpqnInputPolicy {
    private VpqnInputPolicy() {}

    public static final class EnrollPayload {
        public final String controlUrl;
        public final String authKey;
        public final String deviceName;
        public final String splitDnsIp;
        public final String searchDomain;
        public final String dotSni;

        public EnrollPayload(String controlUrl, String authKey, String deviceName,
                             String splitDnsIp, String searchDomain, String dotSni) {
            this.controlUrl = controlUrl == null ? "" : controlUrl;
            this.authKey = authKey == null ? "" : authKey;
            this.deviceName = deviceName == null ? "" : deviceName;
            this.splitDnsIp = splitDnsIp == null ? "" : splitDnsIp;
            this.searchDomain = searchDomain == null ? "" : searchDomain;
            this.dotSni = dotSni == null ? "" : dotSni;
        }
    }

    public static final class PendingAuthSlot {
        private String pending = "";

        public synchronized void set(String key) {
            pending = key == null ? "" : key.trim();
        }

        public synchronized String consume() {
            String k = pending;
            pending = "";
            return k;
        }

        public synchronized void clear() {
            pending = "";
        }

        public synchronized boolean isEmpty() {
            return pending.isEmpty();
        }
    }

    /** Validates coordinator URL (https required, optional loopback http for offline labs). */
    public static String normalizeControlUrl(String raw, boolean allowLoopbackHttp) {
        if (raw == null) return null;
        String s = raw.trim();
        if (s.isEmpty() || containsControlOrSpace(s)) return null;
        URI uri;
        try {
            uri = URI.create(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        if (host.isEmpty()
                || uri.getRawUserInfo() != null
                || uri.getRawQuery() != null
                || uri.getRawFragment() != null) {
            return null;
        }
        if ("https".equals(scheme)) {
            return stripTrailingSlash(uri.toString());
        }
        if (allowLoopbackHttp && "http".equals(scheme)
                && ("127.0.0.1".equals(host)
                    || "localhost".equals(host)
                    || "::1".equals(host)
                    || "[::1]".equals(host))) {
            return stripTrailingSlash(uri.toString());
        }
        return null;
    }

    /** Validates coordinator URL edit against prior saved URL (explicit invalid edits always fail). */
    public static String resolveControlUrlEdit(
            String rawInput,
            String savedControlUrl,
            boolean diskFallbackExists,
            boolean allowLoopbackHttp) {
        String raw = rawInput == null ? "" : rawInput.trim();
        if (!raw.isEmpty()) {
            return normalizeControlUrl(raw, allowLoopbackHttp);
        }
        String saved = savedControlUrl == null ? "" : savedControlUrl.trim();
        if (!saved.isEmpty()) {
            return normalizeControlUrl(saved, allowLoopbackHttp);
        }
        return diskFallbackExists ? "" : null;
    }

    /** Validates a pre-auth key (empty permitted for interactive OIDC/browser flow; rejects whitespace/controls). */
    public static boolean isValidAuthKey(String key) {
        if (key == null) return false;
        String s = key.trim();
        if (s.isEmpty() || s.length() > 512) return false;
        return !containsControlOrSpace(s);
    }

    /** Sanitizes an Android device label into a DNS-safe mesh node hostname (1..63 chars). */
    public static String normalizeDeviceName(String raw) {
        if (raw == null) return "android-node";
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder();
        boolean prevDash = false;
        for (int i = 0; i < lower.length() && sb.length() < 63; i++) {
            char c = lower.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                sb.append(c);
                prevDash = false;
            } else if (!prevDash && sb.length() > 0) {
                sb.append('-');
                prevDash = true;
            }
        }
        while (sb.length() > 0 && sb.charAt(sb.length() - 1) == '-') {
            sb.setLength(sb.length() - 1);
        }
        return sb.length() == 0 ? "android-node" : sb.toString();
    }

    /**
     * Parses a QR code text or clipboard paste into an EnrollPayload.
     * Supports:
     *   1. URI: vpqn://enroll?control=https://vpn.example.com&key=tskey-...&dns=100.64.0.10&domain=mesh.example
     *   2. JSON object: {"control_url": "...", "auth_key": "...", "device_name": "...", "split_dns_ip": "..."}
     *   3. Bare auth key: tskey-auth-...
     *   4. Bare HTTPS control URL: https://vpn.example.com
     *   5. Multi-line key=value text
     */
    public static EnrollPayload parseEnrollmentInput(String raw, boolean allowLoopbackHttp) {
        if (raw == null) return null;
        String s = raw.trim();
        if (s.isEmpty() || s.length() > 8192) return null;

        if (s.startsWith("{") && s.endsWith("}")) {
            try {
                Map<String, Object> m = Json.parseObject(s);
                String ctrl = firstNonEmpty(Json.str(m, "control_url", ""), Json.str(m, "control", ""), Json.str(m, "url", ""));
                String key = firstNonEmpty(Json.str(m, "auth_key", ""), Json.str(m, "key", ""), Json.str(m, "preauth_key", ""));
                String name = firstNonEmpty(Json.str(m, "device_name", ""), Json.str(m, "hostname", ""));
                String dns = firstNonEmpty(Json.str(m, "split_dns_ip", ""), Json.str(m, "dns", ""));
                String dom = firstNonEmpty(Json.str(m, "search_domain", ""), Json.str(m, "domain", ""));
                String sni = firstNonEmpty(Json.str(m, "dot_sni", ""), Json.str(m, "sni", ""));
                return validateParsed(ctrl, key, name, dns, dom, sni, allowLoopbackHttp);
            } catch (RuntimeException e) {
                return null;
            }
        }

        if (s.toLowerCase(Locale.ROOT).startsWith("vpqn://")) {
            URI u;
            try { u = URI.create(s); } catch (IllegalArgumentException e) { return null; }
            String host = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.ROOT);
            String path = u.getPath() == null ? "" : u.getPath();
            if (!"enroll".equals(host) || u.getRawUserInfo() != null || u.getPort() != -1
                    || (!path.isEmpty() && !"/".equals(path))) {
                return null;
            }
            Map<String, String> q = parseQuery(u.getRawQuery());
            return validateParsed(
                    firstNonEmpty(q.get("control"), q.get("control_url"), q.get("url")),
                    firstNonEmpty(q.get("key"), q.get("auth_key"), q.get("token")),
                    firstNonEmpty(q.get("name"), q.get("hostname"), q.get("device")),
                    firstNonEmpty(q.get("dns"), q.get("split_dns_ip")),
                    firstNonEmpty(q.get("domain"), q.get("search_domain")),
                    firstNonEmpty(q.get("sni"), q.get("dot_sni")),
                    allowLoopbackHttp);
        }

        if (!s.contains("\n") && !containsControlOrSpace(s)) {
            if (s.toLowerCase(Locale.ROOT).startsWith("https://") || s.toLowerCase(Locale.ROOT).startsWith("http://")) {
                String norm = normalizeControlUrl(s, allowLoopbackHttp);
                return norm == null ? null : new EnrollPayload(norm, "", "", "", "", "");
            }
            if (s.startsWith("tskey-") || s.length() >= 16) {
                return isValidAuthKey(s) ? new EnrollPayload("", s, "", "", "", "") : null;
            }
        }

        // Multi-line key=value fallback
        Map<String, String> kv = new LinkedHashMap<>();
        for (String line : s.split("\\r?\\n")) {
            int eq = line.indexOf('=');
            if (eq <= 0) continue;
            String k = line.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            String v = line.substring(eq + 1).trim();
            if (!v.isEmpty()) kv.put(k, v);
        }
        if (kv.isEmpty()) return null;
        return validateParsed(
                firstNonEmpty(kv.get("control_url"), kv.get("control"), kv.get("url")),
                firstNonEmpty(kv.get("auth_key"), kv.get("key")),
                firstNonEmpty(kv.get("device_name"), kv.get("hostname")),
                firstNonEmpty(kv.get("split_dns_ip"), kv.get("dns")),
                firstNonEmpty(kv.get("search_domain"), kv.get("domain")),
                firstNonEmpty(kv.get("dot_sni"), kv.get("sni")),
                allowLoopbackHttp);
    }

    private static EnrollPayload validateParsed(
            String rawCtrl, String rawKey, String rawName,
            String rawDns, String rawDom, String rawSni,
            boolean allowLoopbackHttp) {
        String normCtrl = "";
        if (rawCtrl != null && !rawCtrl.trim().isEmpty()) {
            normCtrl = normalizeControlUrl(rawCtrl, allowLoopbackHttp);
            if (normCtrl == null) return null;
        }
        String key = rawKey == null ? "" : rawKey.trim();
        if (!key.isEmpty() && !isValidAuthKey(key)) return null;
        if (normCtrl.isEmpty() && key.isEmpty()) return null;

        String dns = rawDns == null ? "" : rawDns.trim();
        if (!dns.isEmpty() && !VpqnVpnPolicy.isValidVpqnSelfIpv4(dns)) dns = "";

        String dom = rawDom == null ? "" : rawDom.trim().toLowerCase(Locale.ROOT);
        if (!dom.isEmpty() && !VpqnSplitDnsPolicy.isValidDomain(dom)) dom = "";

        String sni = rawSni == null ? "" : rawSni.trim().toLowerCase(Locale.ROOT);
        if (!sni.isEmpty() && !VpqnSplitDnsPolicy.isValidDomain(sni)) sni = "";

        String name = (rawName == null || rawName.trim().isEmpty()) ? "" : normalizeDeviceName(rawName);
        return new EnrollPayload(normCtrl, key, name, dns, dom, sni);
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> m = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) return m;
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) continue;
            try {
                String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8.name()).toLowerCase(Locale.ROOT);
                String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8.name());
                m.put(k, v);
            } catch (Exception ignored) { }
        }
        return m;
    }

    private static boolean containsControlOrSpace(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x20 || c == 0x7F) return true;
        }
        return false;
    }

    private static String stripTrailingSlash(String url) {
        while (url.endsWith("/")) url = url.substring(0, url.length() - 1);
        return url;
    }

    private static String firstNonEmpty(String... vals) {
        for (String v : vals) {
            if (v != null && !v.trim().isEmpty()) return v.trim();
        }
        return "";
    }
}
