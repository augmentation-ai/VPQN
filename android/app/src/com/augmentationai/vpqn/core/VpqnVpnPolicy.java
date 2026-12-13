/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn.core;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Pure, JVM-testable policy for standalone VPQN Android VpnService:
 *   1. Split-route ONLY RFC 6598 CGNAT (100.64.0.0/10) -- never hijack 0.0.0.0/0 or ::/0.
 *   2. Validates self overlay IPv4 strictly within 100.64.0.0/10.
 *   3. Yields cleanly when another VPN holds TRANSPORT_VPN.
 *   4. Filters Android LinkProperties DNS servers for Go's underlay bootstrap resolver.
 *   5. Enforces notification policy (FGS requires notification when active; idle follows user toggle).
 */
public final class VpqnVpnPolicy {
    private VpqnVpnPolicy() {}

    public static final String OVERLAY_ROUTE_PREFIX = "100.64.0.0";
    public static final int OVERLAY_ROUTE_PREFIX_LEN = 10;
    public static final int TUN_MTU = 1280;
    public static final int SELF_IP_PREFIX_LEN = 32;

    /** Strictly validates an IPv4 address in RFC 6598 CGNAT (100.64.0.0/10). */
    public static boolean isValidVpqnSelfIpv4(String ip) {
        if (ip == null) return false;
        String s = ip.trim();
        if (!s.equals(ip) || s.isEmpty() || s.length() > 15) return false;
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) return false;
        int[] oct = new int[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3) return false;
            if (p.length() > 1 && p.charAt(0) == '0') return false;
            int v = 0;
            for (int j = 0; j < p.length(); j++) {
                char c = p.charAt(j);
                if (c < '0' || c > '9') return false;
                v = v * 10 + (c - '0');
            }
            if (v < 0 || v > 255) return false;
            oct[i] = v;
        }
        return oct[0] == 100 && oct[1] >= 64 && oct[1] <= 127;
    }

    /** True if a route would capture all internet traffic (strictly forbidden). */
    public static boolean isForbiddenDefaultRoute(String address, int prefixLen) {
        if (prefixLen <= 0) return true;
        if (address == null) return true;
        String s = address.trim();
        return s.isEmpty() || "0.0.0.0".equals(s) || "::".equals(s) || "0:0:0:0:0:0:0:0".equals(s);
    }

    /** True only when the configured route matches 100.64.0.0/10 split-route CGNAT. */
    public static boolean isAllowedOverlayRoute(String address, int prefixLen) {
        return !isForbiddenDefaultRoute(address, prefixLen)
                && OVERLAY_ROUTE_PREFIX.equals(address)
                && prefixLen == OVERLAY_ROUTE_PREFIX_LEN;
    }

    /** Decides whether VpqnVpnService may establish Android tun0 right now. */
    public static boolean shouldStartSystemTunnel(
            boolean configured,
            boolean userWanted,
            boolean vpnPrepared,
            boolean externalVpnActive,
            String selfIp) {
        return configured
                && userWanted
                && vpnPrepared
                && !externalVpnActive
                && isValidVpqnSelfIpv4(selfIp);
    }

    /** True when another VPN is active and our VpqnVpnService is not holding the slot. */
    public static boolean shouldYieldToExternalVpn(boolean ourVpnActive, boolean anyVpnTransportActive) {
        return anyVpnTransportActive && !ourVpnActive;
    }

    /** Returns true when a running node or active tunnel must restart/rebuild to apply updated config or auth key. */
    public static boolean shouldRestartForConfigChange(
            boolean runningOrActive,
            boolean configChanged,
            boolean hasPendingAuthKey) {
        return runningOrActive && (configChanged || hasPendingAuthKey);
    }

    /** Active Android FGS requires notification; idle persistent notification follows user preference. */
    public static boolean shouldShowStatusNotification(boolean tunnelActive, boolean connecting, boolean persistentToggle) {
        return tunnelActive || connecting || persistentToggle;
    }

    /** Filters Android LinkProperties DNS servers into a safe non-overlay CSV for Go bootstrap DNS. */
    public static String filterUnderlayDnsCsv(List<String> dnsAddresses) {
        if (dnsAddresses == null || dnsAddresses.isEmpty()) return "";
        Set<String> kept = new LinkedHashSet<>();
        for (String raw : dnsAddresses) {
            if (raw == null) continue;
            String s = raw.trim();
            if (s.startsWith("/")) s = s.substring(1);
            int pct = s.indexOf('%');
            if (pct >= 0) s = s.substring(0, pct);
            if (s.isEmpty()) continue;
            if (isValidVpqnSelfIpv4(s)) continue;
            if ("127.0.0.1".equals(s) || "::1".equals(s) || "0.0.0.0".equals(s) || "::".equals(s)) continue;
            if (s.startsWith("127.") || s.startsWith("fe80:") || s.startsWith("FE80:")) continue;
            kept.add(s);
        }
        List<String> out = new ArrayList<>(kept);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < out.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(out.get(i));
        }
        return sb.toString();
    }

    public static String statusSummary(
            boolean userWanted,
            boolean active,
            boolean externalVpnActive,
            boolean needsConsent,
            String selfIp,
            String tunName,
            String lastError,
            String dnsHealthDetail) {
        if (!userWanted) {
            return "Disconnected. Tap Connect to join your VPQN mesh (100.64.0.0/10 split route).";
        }
        if (active) {
            String iface = (tunName == null || tunName.trim().isEmpty()) ? "tun0" : tunName.trim();
            String ipPart = isValidVpqnSelfIpv4(selfIp) ? (" " + selfIp + "/32") : "";
            String dnsPart = (dnsHealthDetail != null && !dnsHealthDetail.trim().isEmpty())
                    ? dnsHealthDetail.trim()
                    : "Split-DNS ready";
            return "Connected (" + iface + ipPart + ", " + OVERLAY_ROUTE_PREFIX + "/" + OVERLAY_ROUTE_PREFIX_LEN + ", " + dnsPart + ")";
        }
        if (externalVpnActive) {
            return "Yielded to external VPN (userspace fallback active).";
        }
        if (needsConsent) {
            return "VPN permission required. Tap Connect to authorize Android tunnel.";
        }
        if (lastError != null && !lastError.trim().isEmpty()) {
            return "Reconnecting (" + lastError.trim() + ")";
        }
        if (!isValidVpqnSelfIpv4(selfIp)) {
            return "Enrolling with coordinator for mesh IP...";
        }
        return "Starting VPQN tunnel (" + selfIp + "/32)...";
    }
}
