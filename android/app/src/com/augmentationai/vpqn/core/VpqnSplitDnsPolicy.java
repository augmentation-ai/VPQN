/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn.core;

import java.io.DataInputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Pure-Java, JVM-testable Split-DNS failsafe state machine and RFC 1035 wire probe helpers.
 * All Split-DNS endpoints, search domains, and optional DoT SNI are supplied via runtime
 * SplitDnsConfig (never hardcoded to any internal hostname or IP).
 */
public final class VpqnSplitDnsPolicy {
    private VpqnSplitDnsPolicy() {}

    public static final int SPLIT_DNS_PORT = 53;
    public static final int SPLIT_DOT_PORT = 853;

    public static final String FALLBACK_DNS_PRIMARY = "1.1.1.1";
    public static final String FALLBACK_DNS_SECONDARY = "9.9.9.9";

    public static final int PROBE_TIMEOUT_MS = 1_500;
    public static final int FAILURES_TO_FALLBACK = 2;
    public static final int SUCCESSES_TO_PROMOTE = 1;

    public static final long INITIAL_COLD_START_DELAY_MS = 1_500L;
    public static final long HEALTHY_PROBE_INTERVAL_MS = 45_000L;
    public static final long HEALTHY_SCREEN_OFF_INTERVAL_MS = 180_000L;
    public static final long FALLBACK_PROBE_INTERVAL_MS = 15_000L;
    public static final long FALLBACK_SCREEN_OFF_INTERVAL_MS = 60_000L;
    public static final long MIN_REBUILD_INTERVAL_MS = 10_000L;

    public enum DnsMode {
        SPLIT_PRIMARY,
        PUBLIC_FALLBACK
    }

    public static final class SplitDnsConfig {
        public final String splitDnsHost;
        public final String searchDomain;
        public final String dotSni;
        public final String probeQname;

        public SplitDnsConfig(String splitDnsHost, String searchDomain, String dotSni, String probeQname) {
            this.splitDnsHost = cleanHost(splitDnsHost);
            this.searchDomain = cleanHost(searchDomain);
            this.dotSni = cleanHost(dotSni);
            String q = cleanHost(probeQname);
            this.probeQname = q.isEmpty() ? this.searchDomain : q;
        }

        public boolean hasSplitDns() {
            return VpqnVpnPolicy.isValidVpqnSelfIpv4(splitDnsHost);
        }

        public boolean hasDotConfig() {
            return hasSplitDns() && isValidDomain(dotSni);
        }

        private static String cleanHost(String s) {
            return s == null ? "" : s.trim().toLowerCase(Locale.ROOT);
        }
    }

    public static final class ProbeSnapshot {
        public final boolean dns53Ok;
        public final long dns53RttMs;
        public final boolean dot853Ok;
        public final long dot853RttMs;
        public final String dotTlsProtocol;
        public final String error;
        public final long probedAtMs;

        public ProbeSnapshot(
                boolean dns53Ok,
                long dns53RttMs,
                boolean dot853Ok,
                long dot853RttMs,
                String dotTlsProtocol,
                String error,
                long probedAtMs) {
            this.dns53Ok = dns53Ok;
            this.dns53RttMs = Math.max(0L, dns53RttMs);
            this.dot853Ok = dot853Ok;
            this.dot853RttMs = Math.max(0L, dot853RttMs);
            this.dotTlsProtocol = dotTlsProtocol == null ? "" : dotTlsProtocol.trim();
            this.error = error == null ? "" : error.trim();
            this.probedAtMs = Math.max(0L, probedAtMs);
        }
    }

    public static final class Transition {
        public final DnsMode mode;
        public final boolean modeChanged;
        public final boolean shouldReapplyTun;
        public final String reason;
        public final int consecutive53Failures;
        public final ProbeSnapshot snapshot;

        public Transition(
                DnsMode mode,
                boolean modeChanged,
                boolean shouldReapplyTun,
                String reason,
                int consecutive53Failures,
                ProbeSnapshot snapshot) {
            this.mode = mode;
            this.modeChanged = modeChanged;
            this.shouldReapplyTun = shouldReapplyTun;
            this.reason = reason == null ? "" : reason;
            this.consecutive53Failures = consecutive53Failures;
            this.snapshot = snapshot;
        }
    }

    /** Returns DNS servers for VpnService.Builder; uses public DNS when fallback or no Split-DNS host configured. */
    public static List<String> resolveDnsServers(DnsMode mode, SplitDnsConfig cfg) {
        if (mode == DnsMode.PUBLIC_FALLBACK || cfg == null || !cfg.hasSplitDns()) {
            return Collections.unmodifiableList(Arrays.asList(FALLBACK_DNS_PRIMARY, FALLBACK_DNS_SECONDARY));
        }
        return Collections.singletonList(cfg.splitDnsHost);
    }

    public static boolean isValidDomain(String domain) {
        if (domain == null) return false;
        String clean = domain.trim().toLowerCase(Locale.ROOT);
        while (clean.endsWith(".")) clean = clean.substring(0, clean.length() - 1);
        if (clean.isEmpty() || clean.length() > 253 || !clean.contains(".")) return false;
        String[] labels = clean.split("\\.", -1);
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63) return false;
            if (label.startsWith("-") || label.endsWith("-")) return false;
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
            }
        }
        return true;
    }

    public static boolean isValidDotProbeConfig(String host, int port, String sni) {
        return VpqnVpnPolicy.isValidVpqnSelfIpv4(host)
                && port == SPLIT_DOT_PORT
                && isValidDomain(sni);
    }

    public static long nextProbeDelayMs(DnsMode mode, boolean screenOn) {
        if (mode == DnsMode.PUBLIC_FALLBACK) {
            return screenOn ? FALLBACK_PROBE_INTERVAL_MS : FALLBACK_SCREEN_OFF_INTERVAL_MS;
        }
        return screenOn ? HEALTHY_PROBE_INTERVAL_MS : HEALTHY_SCREEN_OFF_INTERVAL_MS;
    }

    public static byte[] buildDnsAQuery(int txId, String qname) {
        if (qname == null) return null;
        String clean = qname.trim().toLowerCase(Locale.ROOT);
        while (clean.endsWith(".")) clean = clean.substring(0, clean.length() - 1);
        if (clean.isEmpty() || clean.length() > 253) return null;
        String[] labels = clean.split("\\.", -1);
        int qlen = 1;
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63) return null;
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return null;
            }
            qlen += 1 + label.length();
        }
        byte[] out = new byte[12 + qlen + 4];
        out[0] = (byte) ((txId >>> 8) & 0xFF);
        out[1] = (byte) (txId & 0xFF);
        out[2] = 0x01;
        out[5] = 0x01;
        int pos = 12;
        for (String label : labels) {
            byte[] lb = label.getBytes(StandardCharsets.US_ASCII);
            out[pos++] = (byte) lb.length;
            System.arraycopy(lb, 0, out, pos, lb.length);
            pos += lb.length;
        }
        out[pos++] = 0x00;
        out[pos++] = 0x00;
        out[pos++] = 0x01;
        out[pos++] = 0x00;
        out[pos] = 0x01;
        return out;
    }

    public static boolean isValidDnsResponse(byte[] resp, int len, int expectedTxId) {
        if (resp == null || len < 12 || len > resp.length) return false;
        int gotTxId = ((resp[0] & 0xFF) << 8) | (resp[1] & 0xFF);
        if (gotTxId != (expectedTxId & 0xFFFF)) return false;
        int flags = ((resp[2] & 0xFF) << 8) | (resp[3] & 0xFF);
        if ((flags & 0x8000) == 0) return false;
        int rcode = flags & 0x000F;
        return rcode == 0 || rcode == 3;
    }

    public static long probeUdpDns(String host, int port, String qname, int txId, int timeoutMs) {
        if (host == null || host.trim().isEmpty() || port <= 0 || port > 65535) return -1L;
        byte[] query = buildDnsAQuery(txId, qname);
        if (query == null) return -1L;
        int boundedTimeout = Math.max(100, Math.min(timeoutMs, 5_000));
        long startNs = System.nanoTime();
        try (DatagramSocket sock = new DatagramSocket()) {
            sock.setSoTimeout(boundedTimeout);
            InetAddress addr = InetAddress.getByName(host.trim());
            sock.send(new DatagramPacket(query, query.length, addr, port));
            byte[] buf = new byte[512];
            DatagramPacket reply = new DatagramPacket(buf, buf.length);
            sock.receive(reply);
            if (!isValidDnsResponse(reply.getData(), reply.getLength(), txId)) return -1L;
            return Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
        } catch (Exception e) {
            return -1L;
        }
    }

    public static long probeTcpDns(String host, int port, String qname, int txId, int timeoutMs) {
        if (host == null || host.trim().isEmpty() || port <= 0 || port > 65535) return -1L;
        byte[] query = buildDnsAQuery(txId, qname);
        if (query == null) return -1L;
        int boundedTimeout = Math.max(100, Math.min(timeoutMs, 5_000));
        long startNs = System.nanoTime();
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress(InetAddress.getByName(host.trim()), port), boundedTimeout);
            sock.setSoTimeout(boundedTimeout);
            OutputStream os = sock.getOutputStream();
            byte[] framed = new byte[2 + query.length];
            framed[0] = (byte) ((query.length >>> 8) & 0xFF);
            framed[1] = (byte) (query.length & 0xFF);
            System.arraycopy(query, 0, framed, 2, query.length);
            os.write(framed);
            os.flush();
            DataInputStream dis = new DataInputStream(sock.getInputStream());
            int respLen = dis.readUnsignedShort();
            if (respLen < 12 || respLen > 4096) return -1L;
            byte[] buf = new byte[respLen];
            dis.readFully(buf);
            if (!isValidDnsResponse(buf, respLen, txId)) return -1L;
            return Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
        } catch (Exception e) {
            return -1L;
        }
    }

    public static final class HealthTracker {
        private DnsMode mode = DnsMode.SPLIT_PRIMARY;
        private int consecutive53Failures = 0;
        private int consecutive53Successes = 0;
        private long lastRebuildMs = 0L;
        private ProbeSnapshot lastSnapshot = null;

        public synchronized DnsMode mode() { return mode; }
        public synchronized int consecutive53Failures() { return consecutive53Failures; }
        public synchronized ProbeSnapshot lastSnapshot() { return lastSnapshot; }

        public synchronized void reset() {
            mode = DnsMode.SPLIT_PRIMARY;
            consecutive53Failures = 0;
            consecutive53Successes = 0;
            lastRebuildMs = 0L;
            lastSnapshot = null;
        }

        public synchronized void syncActiveModeOnReapplyFailure(DnsMode actualActiveMode, long nowMs) {
            if (actualActiveMode == null) return;
            mode = actualActiveMode;
            lastRebuildMs = Math.max(1L, nowMs);
        }

        public synchronized Transition recordProbe(ProbeSnapshot snap, long nowMs) {
            if (snap == null) {
                return new Transition(mode, false, false, "null_snapshot", consecutive53Failures, lastSnapshot);
            }
            lastSnapshot = snap;
            boolean canRebuild = lastRebuildMs <= 0L
                    || nowMs < lastRebuildMs
                    || (nowMs - lastRebuildMs) >= MIN_REBUILD_INTERVAL_MS;

            if (snap.dns53Ok) {
                consecutive53Failures = 0;
                consecutive53Successes++;
                if (mode == DnsMode.PUBLIC_FALLBACK && consecutive53Successes >= SUCCESSES_TO_PROMOTE) {
                    if (canRebuild) {
                        mode = DnsMode.SPLIT_PRIMARY;
                        lastRebuildMs = Math.max(1L, nowMs);
                        return new Transition(mode, true, true, "split_dns_recovered_promote", 0, snap);
                    }
                    return new Transition(mode, false, false, "split_dns_promote_cooldown", 0, snap);
                }
                return new Transition(mode, false, false, "split_dns_healthy", 0, snap);
            }

            consecutive53Successes = 0;
            consecutive53Failures++;
            if (mode == DnsMode.SPLIT_PRIMARY && consecutive53Failures >= FAILURES_TO_FALLBACK) {
                if (canRebuild) {
                    mode = DnsMode.PUBLIC_FALLBACK;
                    lastRebuildMs = Math.max(1L, nowMs);
                    return new Transition(mode, true, true, "split_dns_unreachable_fallback", consecutive53Failures, snap);
                }
                return new Transition(mode, false, false, "split_dns_fallback_cooldown", consecutive53Failures, snap);
            }
            if (mode == DnsMode.PUBLIC_FALLBACK) {
                return new Transition(mode, false, false, "split_dns_still_unreachable", consecutive53Failures, snap);
            }
            return new Transition(mode, false, false, "split_dns_transient_miss", consecutive53Failures, snap);
        }
    }

    public static String formatUiHealthDetail(DnsMode mode, SplitDnsConfig cfg, ProbeSnapshot snap) {
        if (cfg == null || !cfg.hasSplitDns()) {
            return "Standard DNS (1.1.1.1 / 9.9.9.9)";
        }
        if (mode == DnsMode.PUBLIC_FALLBACK) {
            return "Fallback DNS " + FALLBACK_DNS_PRIMARY + "/" + FALLBACK_DNS_SECONDARY
                    + " (retrying " + cfg.splitDnsHost + ":53)";
        }
        if (snap == null) {
            return "Split-DNS " + cfg.splitDnsHost + " (checking :53)";
        }
        String d53 = snap.dns53Ok ? (":53 OK " + snap.dns53RttMs + "ms") : ":53 retrying";
        if (cfg.hasDotConfig()) {
            String d853 = snap.dot853Ok
                    ? ("DoT :853 " + (snap.dotTlsProtocol.isEmpty() ? "TLS" : snap.dotTlsProtocol) + " " + snap.dot853RttMs + "ms")
                    : "DoT :853 N/A";
            return "Split-DNS " + cfg.splitDnsHost + " (" + d53 + ", " + d853 + ")";
        }
        return "Split-DNS " + cfg.splitDnsHost + " (" + d53 + ")";
    }
}
