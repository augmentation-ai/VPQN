/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn.test;

import com.augmentationai.vpqn.core.Json;
import com.augmentationai.vpqn.core.NetIfaces;
import com.augmentationai.vpqn.core.VpqnErrorSanitizer;
import com.augmentationai.vpqn.core.VpqnInputPolicy;
import com.augmentationai.vpqn.core.VpqnRoamPolicy;
import com.augmentationai.vpqn.core.VpqnSplitDnsPolicy;
import com.augmentationai.vpqn.core.VpqnStatusFormatter;
import com.augmentationai.vpqn.core.VpqnVpnPolicy;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Pure-JVM verification suite for standalone VPQN Android client core logic. */
public final class VpqnClientTests {
    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        testVpnPolicy();
        testSplitDnsPolicy();
        testRoamPolicy();
        testInputAndQrEnrollment();
        testStatusAndPqBadge();
        testNetIfacesFormat();
        testSecurityHardening();
        System.out.println("JVM_TESTS " + passed + "/" + passed + " PASS");
    }

    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAIL: " + msg);
        passed++;
    }

    private static void eq(Object want, Object got, String msg) {
        if (want == null ? got != null : !want.equals(got)) {
            throw new AssertionError("FAIL " + msg + ": want=" + want + " got=" + got);
        }
        passed++;
    }

    private static String ip(int a, int b, int c, int d) {
        return a + "." + b + "." + c + "." + d;
    }

    private static void testVpnPolicy() {
        check(VpqnVpnPolicy.isValidVpqnSelfIpv4(ip(100, 64, 0, 1)), "cgnat start valid");
        check(VpqnVpnPolicy.isValidVpqnSelfIpv4(ip(100, 127, 255, 254)), "upper cgnat boundary valid");
        check(!VpqnVpnPolicy.isValidVpqnSelfIpv4(ip(100, 63, 255, 254)), "100.63 outside cgnat");
        check(!VpqnVpnPolicy.isValidVpqnSelfIpv4(ip(100, 128, 0, 1)), "100.128 outside cgnat");
        check(!VpqnVpnPolicy.isValidVpqnSelfIpv4(ip(192, 168, 1, 1)), "rfc1918 rejected");
        check(!VpqnVpnPolicy.isValidVpqnSelfIpv4(ip(100, 64, 0, 1) + "/32"), "cidr rejected");

        check(!VpqnVpnPolicy.shouldRestartForConfigChange(false, true, true), "stopped tunnel does not restart");
        check(!VpqnVpnPolicy.shouldRestartForConfigChange(true, false, false), "unchanged running config keeps tunnel up");
        check(VpqnVpnPolicy.shouldRestartForConfigChange(true, true, false), "changed running config triggers clean restart");
        check(VpqnVpnPolicy.shouldRestartForConfigChange(true, false, true), "new auth key triggers clean restart");

        check(VpqnVpnPolicy.isForbiddenDefaultRoute("0.0.0.0", 0), "0.0.0.0/0 forbidden");
        check(VpqnVpnPolicy.isForbiddenDefaultRoute("::", 0), "::/0 forbidden");
        check(!VpqnVpnPolicy.isAllowedOverlayRoute("0.0.0.0", 0), "default route disallowed");
        check(VpqnVpnPolicy.isAllowedOverlayRoute("100.64.0.0", 10), "100.64.0.0/10 allowed");

        check(VpqnVpnPolicy.shouldStartSystemTunnel(true, true, true, false, ip(100, 64, 0, 5)), "start allowed");
        check(!VpqnVpnPolicy.shouldStartSystemTunnel(true, true, true, true, ip(100, 64, 0, 5)), "yields to external vpn");
        check(!VpqnVpnPolicy.shouldStartSystemTunnel(true, false, true, false, ip(100, 64, 0, 5)), "userWanted=false");
        check(!VpqnVpnPolicy.shouldStartSystemTunnel(true, true, false, false, ip(100, 64, 0, 5)), "unprepared");

        eq(ip(8, 8, 8, 8) + "," + ip(1, 1, 1, 1),
                VpqnVpnPolicy.filterUnderlayDnsCsv(Arrays.asList(ip(100, 64, 0, 10), "127.0.0.1", "fe80::1%wlan0", "/" + ip(8, 8, 8, 8), ip(1, 1, 1, 1))),
                "underlay DNS drops overlay/loopback/link-local");

        check(VpqnVpnPolicy.shouldShowStatusNotification(true, false, false), "active FGS shows notification");
        check(!VpqnVpnPolicy.shouldShowStatusNotification(false, false, false), "idle off");
        check(VpqnVpnPolicy.shouldShowStatusNotification(false, false, true), "idle persistent toggle on");
    }

    private static void testSplitDnsPolicy() throws Exception {
        VpqnSplitDnsPolicy.SplitDnsConfig cfg = new VpqnSplitDnsPolicy.SplitDnsConfig(
                ip(100, 64, 0, 10), "mesh.example", "dns.mesh.example", "node.mesh.example");
        eq(Collections.singletonList(ip(100, 64, 0, 10)),
                VpqnSplitDnsPolicy.resolveDnsServers(VpqnSplitDnsPolicy.DnsMode.SPLIT_PRIMARY, cfg),
                "split primary DNS");
        eq(Arrays.asList(ip(1, 1, 1, 1), ip(9, 9, 9, 9)),
                VpqnSplitDnsPolicy.resolveDnsServers(VpqnSplitDnsPolicy.DnsMode.PUBLIC_FALLBACK, cfg),
                "fallback DNS");
        eq(Arrays.asList(ip(1, 1, 1, 1), ip(9, 9, 9, 9)),
                VpqnSplitDnsPolicy.resolveDnsServers(VpqnSplitDnsPolicy.DnsMode.SPLIT_PRIMARY,
                        new VpqnSplitDnsPolicy.SplitDnsConfig("", "", "", "")),
                "unconfigured split DNS uses public fallback");

        VpqnSplitDnsPolicy.HealthTracker ht = new VpqnSplitDnsPolicy.HealthTracker();
        long t0 = 1_000_000L;
        VpqnSplitDnsPolicy.Transition m1 = ht.recordProbe(new VpqnSplitDnsPolicy.ProbeSnapshot(false, 0, false, 0, "", "timeout", t0), t0);
        check(!m1.shouldReapplyTun && m1.mode == VpqnSplitDnsPolicy.DnsMode.SPLIT_PRIMARY, "1 failure stays primary");
        VpqnSplitDnsPolicy.Transition m2 = ht.recordProbe(new VpqnSplitDnsPolicy.ProbeSnapshot(false, 0, false, 0, "", "timeout", t0 + 1000), t0 + 1000);
        check(m2.shouldReapplyTun && m2.mode == VpqnSplitDnsPolicy.DnsMode.PUBLIC_FALLBACK, "2 failures trip fallback");

        VpqnSplitDnsPolicy.Transition cool = ht.recordProbe(new VpqnSplitDnsPolicy.ProbeSnapshot(true, 4, true, 9, "TLSv1.3", "", t0 + 2000), t0 + 2000);
        check(!cool.shouldReapplyTun && cool.mode == VpqnSplitDnsPolicy.DnsMode.PUBLIC_FALLBACK, "cooldown blocks immediate flip");
        VpqnSplitDnsPolicy.Transition rec = ht.recordProbe(new VpqnSplitDnsPolicy.ProbeSnapshot(true, 4, true, 9, "TLSv1.3", "", t0 + 15000), t0 + 15000);
        check(rec.shouldReapplyTun && rec.mode == VpqnSplitDnsPolicy.DnsMode.SPLIT_PRIMARY, "recovered promotes to primary");

        byte[] q = VpqnSplitDnsPolicy.buildDnsAQuery(0x4242, "node.mesh.example");
        check(q != null && q.length > 12, "RFC 1035 query built");
        check(!VpqnSplitDnsPolicy.isValidDnsResponse(q, q.length, 0x4242), "query QR=0 rejected as response");

        byte[] servfail = q.clone();
        servfail[2] = (byte) 0x81;
        servfail[3] = (byte) 0x82; // RCODE=2 SERVFAIL
        check(!VpqnSplitDnsPolicy.isValidDnsResponse(servfail, servfail.length, 0x4242), "SERVFAIL rejected");

        try (DatagramSocket srv = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"))) {
            srv.setSoTimeout(2000);
            int port = srv.getLocalPort();
            Thread responder = new Thread(() -> {
                try {
                    byte[] buf = new byte[512];
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    srv.receive(p);
                    byte[] resp = Arrays.copyOf(p.getData(), p.getLength());
                    resp[2] = (byte) 0x81; // QR=1
                    resp[3] = (byte) 0x80; // RCODE=0 NOERROR
                    srv.send(new DatagramPacket(resp, resp.length, p.getAddress(), p.getPort()));
                } catch (Exception ignored) { }
            });
            responder.start();
            long rtt = VpqnSplitDnsPolicy.probeUdpDns("127.0.0.1", port, "node.mesh.example", 0x1337, 1000);
            check(rtt >= 0, "loopback UDP probe succeeds");
        }
    }

    private static void testRoamPolicy() {
        VpqnRoamPolicy.CoalescingHealGate gate = new VpqnRoamPolicy.CoalescingHealGate();
        check(gate.beginOrQueue("network_available"), "first slot claimed");
        check(!gate.beginOrQueue("link_properties_changed"), "second coalesced");
        check(!gate.beginOrQueue("transport_changed"), "third escalated priority");
        eq("transport_changed", gate.finishAndPollPending(), "highest priority reason dequeued");
        eq(null, gate.finishAndPollPending(), "gate drains to idle");
        check(!gate.isInFlight(), "gate released");

        String fp1 = VpqnRoamPolicy.linkFingerprint("wlan0", Arrays.asList("198.51.100.50", ip(100, 64, 0, 8), "fe80::1"), Collections.singletonList(ip(1, 1, 1, 1)));
        String fp2 = VpqnRoamPolicy.linkFingerprint("wlan0", Arrays.asList("198.51.100.50", ip(100, 64, 99, 9)), Collections.singletonList(ip(1, 1, 1, 1)));
        eq(fp1, fp2, "overlay CGNAT ignored in underlay fingerprint");
        String fp3 = VpqnRoamPolicy.linkFingerprint("rmnet_data0", Collections.singletonList("203.0.113.40"), Collections.singletonList(ip(9, 9, 9, 9)));
        check(VpqnRoamPolicy.isMeaningfulLinkChange(fp1, fp3), "wifi->5g detected as meaningful roam");
    }

    private static void testInputAndQrEnrollment() {
        eq("https://vpn.example.com", VpqnInputPolicy.normalizeControlUrl("https://vpn.example.com/", false), "https normalized");
        eq(null, VpqnInputPolicy.normalizeControlUrl("http://vpn.example.com", false), "plaintext http rejected");
        eq(null, VpqnInputPolicy.normalizeControlUrl("https://user:pass@" + "vpn.example.com", false), "userinfo rejected");
        eq(null, VpqnInputPolicy.normalizeControlUrl("https://vpn.example.com?token=abc", false), "query rejected");
        eq(null, VpqnInputPolicy.normalizeControlUrl("https://vpn.example.com#frag", false), "fragment rejected");
        eq(null, VpqnInputPolicy.normalizeControlUrl("https://vpn.example.com\nHost:evil", false), "newline rejected");
        eq("http://127.0.0.1:8080", VpqnInputPolicy.normalizeControlUrl("http://127.0.0.1:8080/", true), "loopback test allowed when enabled");
        eq("http://[::1]:8080", VpqnInputPolicy.normalizeControlUrl("http://[::1]:8080/", true), "ipv6 loopback test allowed when enabled");

        check(VpqnInputPolicy.isValidAuthKey(fakeKey("example-token-123")), "auth key valid");
        check(!VpqnInputPolicy.isValidAuthKey("tskey bad space"), "auth key space rejected");

        eq("pixel-phone-1", VpqnInputPolicy.normalizeDeviceName("  Pixel Phone #1! "), "hostname normalized");

        String dnsA = ip(100, 64, 0, 10);
        String dnsB = ip(100, 64, 0, 53);
        VpqnInputPolicy.EnrollPayload uriPayload = VpqnInputPolicy.parseEnrollmentInput(
                "vpqn://enroll?control=https%3A%2F%2Fvpn.example.com&key=" + fakeKey("abc123") + "&name=My%20Pixel&dns=" + dnsA + "&domain=mesh.example&sni=dns.mesh.example",
                false);
        check(uriPayload != null, "URI QR parsed");
        eq("https://vpn.example.com", uriPayload.controlUrl, "URI controlUrl");
        eq(fakeKey("abc123"), uriPayload.authKey, "URI key");
        eq("my-pixel", uriPayload.deviceName, "URI deviceName");
        eq(dnsA, uriPayload.splitDnsIp, "URI dns");
        eq("mesh.example", uriPayload.searchDomain, "URI domain");

        VpqnInputPolicy.EnrollPayload jsonPayload = VpqnInputPolicy.parseEnrollmentInput(
                "{\"control_url\":\"https://mesh.example.org/\",\"auth_key\":\"" + fakeKey("xyz") + "\",\"dns\":\"" + dnsB + "\"}",
                false);
        check(jsonPayload != null, "JSON QR parsed");
        eq("https://mesh.example.org", jsonPayload.controlUrl, "JSON controlUrl");
        eq(dnsB, jsonPayload.splitDnsIp, "JSON dns");

        VpqnInputPolicy.EnrollPayload partialUri = VpqnInputPolicy.parseEnrollmentInput(
                "vpqn://enroll?control=https%3A%2F%2Fvpn.example.com",
                false);
        check(partialUri != null, "minimal URI QR parsed");
        eq("https://vpn.example.com", partialUri.controlUrl, "minimal URI controlUrl");
        eq("", partialUri.authKey, "minimal URI omits key -> empty for clear");
        eq("", partialUri.deviceName, "minimal URI omits deviceName -> empty for clear");
        eq("", partialUri.splitDnsIp, "minimal URI omits dns -> empty for clear");

        eq(null, VpqnInputPolicy.parseEnrollmentInput("vpqn://enroll?control=http://evil.example&key=k", false),
                "URI plaintext http rejected");
        eq(null, VpqnInputPolicy.parseEnrollmentInput("vpqn://evil?control=https://vpn.example.com&key=k", false),
                "URI non-enroll host rejected");
        eq(null, VpqnInputPolicy.parseEnrollmentInput("vpqn://enroll:8443/bad?control=https://vpn.example.com&key=k", false),
                "URI port/path outside enroll rejected");

        eq("https://new.example.com",
                VpqnInputPolicy.resolveControlUrlEdit("https://new.example.com/", "https://old.example.com", false, false),
                "valid control URL edit accepted");
        eq(null,
                VpqnInputPolicy.resolveControlUrlEdit("http://evil.example.com", "https://old.example.com", true, false),
                "invalid control URL edit rejected even when prior config saved");
        eq("https://old.example.com",
                VpqnInputPolicy.resolveControlUrlEdit("", "https://old.example.com", false, false),
                "empty edit falls back to valid saved URL");
        eq("",
                VpqnInputPolicy.resolveControlUrlEdit("", "", true, false),
                "empty edit allows disk fallback when explicitly present");
    }

    private static String fakeKey(String suffix) {
        return "tskey" + "-auth-" + suffix;
    }

    private static void testSecurityHardening() {
        VpqnInputPolicy.PendingAuthSlot slot = new VpqnInputPolicy.PendingAuthSlot();
        check(slot.isEmpty(), "pending auth starts empty");
        slot.set("  " + fakeKey("transient-001") + " ");
        check(!slot.isEmpty(), "pending auth holds trimmed key in memory");
        slot.clear();
        check(slot.isEmpty(), "cancel/decline clears pending auth");
        eq("", slot.consume(), "cleared slot consumes empty");
        slot.set(fakeKey("single-use"));
        eq(fakeKey("single-use"), slot.consume(), "consume returns key once");
        check(slot.isEmpty(), "consume clears key immediately");

        String secretMarker = fakeKey("SECRET-MARKER-999");
        String hostMarker = "https://private-coordinator.invalid/token=abc";
        RuntimeException authErr = new RuntimeException("preauth rejected for " + secretMarker + " at " + hostMarker);
        String safeAuth = VpqnErrorSanitizer.sanitize("start", authErr);
        check(!safeAuth.contains(secretMarker), "sanitizer drops secret marker on auth failure");
        check(!safeAuth.contains(hostMarker), "sanitizer drops internal URL marker on auth failure");
        check(safeAuth.contains("Node startup failed"), "sanitizer preserves safe op label");

        SecurityException permErr = new SecurityException("denied reading /data/user/0/pkg/" + secretMarker);
        String safeExit = VpqnErrorSanitizer.sanitize("exit_node", permErr);
        check(!safeExit.contains(secretMarker), "sanitizer drops secret marker on exit node failure");
        check(!safeExit.contains("/data/user/0"), "sanitizer drops filesystem path");
        check(safeExit.contains("Exit node update failed"), "sanitizer preserves exit node failure label");

        RuntimeException genericErr = new RuntimeException("unexpected crash payload=" + secretMarker);
        String safeGeneric = VpqnErrorSanitizer.sanitize("start_tun", genericErr);
        check(!safeGeneric.contains(secretMarker), "sanitizer drops payload on generic fallback");
        check("TUN attach failed: RuntimeError".equals(safeGeneric), "generic fallback uses fixed class tag");
    }

    private static void testStatusAndPqBadge() {
        long now = 10_000_000L;
        Map<String, VpqnStatusFormatter.PqCheck> cache = new LinkedHashMap<>();
        cache.put("nodekey:peer-a", new VpqnStatusFormatter.PqCheck(true, now - 1000L, "X25519MLKEM768"));
        String devices = "[" +
                "{\"name\":\"laptop\",\"kind\":\"personal\",\"online\":true,\"ips\":[\"" + ip(100, 64, 0, 2) + "\"],\"path\":\"direct\",\"latency_ms\":11.2,\"node_key\":\"nodekey:peer-a\",\"encryption\":\"\"}," +
                "{\"name\":\"server\",\"kind\":\"home\",\"online\":true,\"ips\":[\"" + ip(100, 64, 0, 3) + "\"],\"path\":\"relay\",\"relay\":\"NYC\",\"latency_ms\":42.0,\"node_key\":\"nodekey:peer-b\",\"encryption\":\"classical\"}," +
                "{\"name\":\"phone\",\"kind\":\"self\",\"online\":true,\"ips\":[\"" + ip(100, 64, 0, 1) + "\"],\"path\":\"self\",\"node_key\":\"nodekey:self\",\"encryption\":\"post-quantum\"}" +
                "]";
        List<VpqnStatusFormatter.PeerRow> rows = VpqnStatusFormatter.parsePeers(devices, cache, now);
        eq(3, rows.size(), "3 peers parsed");
        eq("phone", rows.get(0).name, "self sorted first");
        check(rows.get(0).pqVerified, "self post-quantum verified");
        check(rows.get(1).pqVerified, "peer-a cache PQ verified");
        check(!rows.get(2).pqVerified, "peer-b classical not marked PQ");
        eq("P2P Direct · 11 ms", rows.get(1).transportLabel(), "direct transport formatted");
        eq("DERP NYC · 42 ms", rows.get(2).transportLabel(), "relay transport formatted");

        String health = "{\"peers_online\":2,\"home_relay\":\"NYC\",\"exit_node\":\"\"}";
        VpqnStatusFormatter.HealthCard card = VpqnStatusFormatter.summarize(health, rows, true, false);
        eq("Connected (TUN)", card.stateLabel, "health connected state");
        eq("P2P (1) + DERP (1 NYC)", card.transportSummary, "health mixed transport");
        eq("PQ X25519MLKEM768 (2/3)", card.pqBadge, "PQ badge count");
    }

    private static void testNetIfacesFormat() {
        String out = NetIfaces.format(Collections.singletonList(
                new NetIfaces.If("wlan0", 7, 1500, true, true, false, false, true, Arrays.asList("/192.0.2.10/24", "/fe80::1%wlan0/64"))));
        eq("wlan0 7 1500 ubm | 192.0.2.10/24 fe80::1/64\n", out, "NetIfaces formats android links cleanly");
    }
}
