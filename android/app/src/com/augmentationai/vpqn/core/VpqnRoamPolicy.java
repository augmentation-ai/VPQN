/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Pure-Java VPQN roaming, single-flight heal coalescing, and stop/start lifecycle
 * serialization policy for Wi-Fi <-> 5G handoffs with zero unbounded thread churn.
 */
public final class VpqnRoamPolicy {
    private VpqnRoamPolicy() {}

    public static final long STOP_JOIN_TIMEOUT_MS = 4_000L;

    public static int healReasonPriority(String reason) {
        if (reason == null) return 0;
        String r = reason.trim().toLowerCase(Locale.ROOT);
        if (r.contains("transport_changed")) return 4;
        if (r.contains("link_properties_changed")) return 3;
        if (r.contains("network available") || r.contains("network_available")) return 2;
        if (r.contains("wake") || r.contains("resume")) return 2;
        return 1;
    }

    public static String pickHigherPriorityReason(String existing, String incoming) {
        if (existing == null || existing.trim().isEmpty()) return incoming == null ? "roam" : incoming;
        if (incoming == null || incoming.trim().isEmpty()) return existing;
        return healReasonPriority(incoming) >= healReasonPriority(existing) ? incoming : existing;
    }

    public static final class CoalescingHealGate {
        private boolean inFlight;
        private String pendingReason;
        private int coalescedCount;

        public synchronized boolean beginOrQueue(String reason) {
            String clean = (reason == null || reason.trim().isEmpty()) ? "roam" : reason.trim();
            if (!inFlight) {
                inFlight = true;
                pendingReason = null;
                return true;
            }
            pendingReason = pickHigherPriorityReason(pendingReason, clean);
            coalescedCount++;
            return false;
        }

        public synchronized String finishAndPollPending() {
            if (pendingReason != null) {
                String next = pendingReason;
                pendingReason = null;
                return next;
            }
            inFlight = false;
            return null;
        }

        public synchronized boolean isInFlight() { return inFlight; }
        public synchronized int coalescedCount() { return coalescedCount; }
        public synchronized void reset() {
            inFlight = false;
            pendingReason = null;
        }
    }

    public static String linkFingerprint(String ifaceName, List<String> addresses, List<String> dnsServers) {
        String iface = ifaceName == null ? "" : ifaceName.trim().toLowerCase(Locale.ROOT);
        List<String> cleanAddrs = normalizeAddresses(addresses);
        List<String> cleanDns = normalizeAddresses(dnsServers);
        if (iface.isEmpty() && cleanAddrs.isEmpty() && cleanDns.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("if=").append(iface).append("|ip=");
        for (int i = 0; i < cleanAddrs.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(cleanAddrs.get(i));
        }
        sb.append("|dns=");
        for (int i = 0; i < cleanDns.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(cleanDns.get(i));
        }
        return sb.toString();
    }

    public static boolean isMeaningfulLinkChange(String prevFingerprint, String curFingerprint) {
        if (prevFingerprint == null || prevFingerprint.isEmpty()) return false;
        if (curFingerprint == null || curFingerprint.isEmpty()) return false;
        return !prevFingerprint.equals(curFingerprint);
    }

    public static boolean mustAwaitPendingStop(int stopsInFlight) {
        return stopsInFlight > 0;
    }

    private static List<String> normalizeAddresses(List<String> raw) {
        List<String> out = new ArrayList<>();
        if (raw == null) return out;
        for (String item : raw) {
            if (item == null) continue;
            String s = item.trim().toLowerCase(Locale.ROOT);
            int pct = s.indexOf('%');
            if (pct >= 0) s = s.substring(0, pct);
            if (s.isEmpty()) continue;
            if (s.startsWith("127.") || "::1".equals(s) || s.startsWith("fe80:") || s.startsWith("169.254.")) {
                continue;
            }
            if (isOverlayCgnatIpv4(s)) {
                continue;
            }
            if (!out.contains(s)) out.add(s);
        }
        Collections.sort(out);
        return out;
    }

    private static boolean isOverlayCgnatIpv4(String ip) {
        int slash = ip.indexOf('/');
        String host = slash >= 0 ? ip.substring(0, slash) : ip;
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;
        try {
            int a = Integer.parseInt(parts[0]);
            int b = Integer.parseInt(parts[1]);
            return a == 100 && b >= 64 && b <= 127;
        } catch (NumberFormatException e) {
            return false;
        }
    }
}
