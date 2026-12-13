/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn.core;

import java.io.IOException;
import java.util.Locale;
import java.util.concurrent.TimeoutException;

/**
 * Redacts arbitrary native/runtime exception messages into fixed safe operational categories
 * so secrets, tokens, URLs, or internal file paths never reach Android logs or UI status.
 */
public final class VpqnErrorSanitizer {
    private VpqnErrorSanitizer() {}

    public static String sanitize(String operation, Throwable t) {
        String op = sanitizeOpLabel(operation);
        if (t == null) return op + ": unknown error";

        String raw = t.getMessage();
        String low = raw == null ? "" : raw.toLowerCase(Locale.ROOT);

        if (containsAny(low, "preauth", "auth key", "unauthorized", "forbidden", "invalid key", "401", "403")) {
            return op + ": enrollment rejected (check pre-auth key)";
        }
        if (containsAny(low, "x509", "certificate", "handshake", "tls", "ssl")) {
            return op + ": TLS verification failed";
        }
        if (containsAny(low, "timed out", "timeout", "deadline exceeded")) {
            return op + ": connection timed out";
        }
        if (containsAny(low, "nxdomain", "lookup", "dns", "no such host")) {
            return op + ": DNS resolution failed";
        }
        if (containsAny(low, "permission", "security", "denied", "eperm", "eacces")) {
            return op + ": system permission denied";
        }
        if (containsAny(low, "tun", "vpn", "interface", "fd")) {
            return op + ": VPN interface setup failed";
        }
        if (containsAny(low, "refused", "unreachable", "connect", "eof", "reset")) {
            return op + ": coordinator unreachable";
        }
        return op + ": " + safeExceptionType(t);
    }

    private static String sanitizeOpLabel(String operation) {
        if ("start".equals(operation)) return "Node startup failed";
        if ("start_tun".equals(operation)) return "TUN attach failed";
        if ("exit_node".equals(operation)) return "Exit node update failed";
        if ("heal".equals(operation)) return "Path heal failed";
        if ("pq_check".equals(operation)) return "PQ check failed";
        if ("fgs_start".equals(operation)) return "Foreground service start blocked";
        if ("vpn_establish".equals(operation)) return "VPN establish failed";
        if ("socket_protect".equals(operation)) return "Socket protector failed";
        if ("network_cb".equals(operation)) return "Network monitor unavailable";
        if ("dns_probe".equals(operation)) return "DNS health probe failed";
        return "Operation failed";
    }

    private static String safeExceptionType(Throwable t) {
        if (t instanceof SecurityException) return "SecurityException";
        if (t instanceof IllegalArgumentException) return "IllegalArgumentException";
        if (t instanceof IllegalStateException) return "IllegalStateException";
        if (t instanceof TimeoutException) return "TimeoutException";
        if (t instanceof IOException) return "IOException";
        if (t instanceof RuntimeException) return "RuntimeError";
        return "NativeError";
    }

    private static boolean containsAny(String haystack, String... needles) {
        for (String n : needles) {
            if (haystack.contains(n)) return true;
        }
        return false;
    }
}
