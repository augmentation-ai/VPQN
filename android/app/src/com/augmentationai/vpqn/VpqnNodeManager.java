/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.util.Log;

import com.augmentationai.vpqn.core.NetIfaces;
import com.augmentationai.vpqn.core.VpqnErrorSanitizer;
import com.augmentationai.vpqn.core.VpqnInputPolicy;
import com.augmentationai.vpqn.core.VpqnRoamPolicy;
import com.augmentationai.vpqn.core.VpqnStatusFormatter;
import com.augmentationai.vpqn.core.VpqnVpnPolicy;

import java.io.File;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import vpqn.mobile.InterfaceLister;
import vpqn.mobile.Mobile;

/**
 * Manages the embedded Go-mobile vpqn.aar lifecycle, OS interface/network roam
 * callbacks with single-flight coalesced heals, and cached mesh/PQ telemetry.
 */
public final class VpqnNodeManager {
    private VpqnNodeManager() {}

    private static final String TAG = "vpqn-node";
    private static final ExecutorService NET_EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "vpqn-net");
        t.setDaemon(true);
        return t;
    });
    private static final VpqnRoamPolicy.CoalescingHealGate HEAL_GATE = new VpqnRoamPolicy.CoalescingHealGate();
    private static final AtomicBoolean CALLBACK_REGISTERED = new AtomicBoolean(false);
    private static final AtomicBoolean CRASH_LOG_SET = new AtomicBoolean(false);
    private static final AtomicBoolean INTERFACE_LISTER_SET = new AtomicBoolean(false);

    private static volatile boolean nodeRunning;
    private static volatile String lastKnownSelfIp = "";
    private static volatile String lastHealthJson = "";
    private static volatile String lastDevicesJson = "[]";
    private static volatile String lastDoctorJson = "[]";
    private static volatile String lastExitNodesJson = "[]";
    private static volatile String lastError = "";
    private static volatile String lastFingerprint = "";

    public static boolean isRunning() { return nodeRunning; }
    public static String lastError() { return lastError; }
    public static void recordNonFatalError(String safeMsg) { lastError = safeMsg == null ? "" : safeMsg; }
    public static String lastHealthJson() { return lastHealthJson; }
    public static String lastDevicesJson() { return lastDevicesJson; }
    public static String lastDoctorJson() { return lastDoctorJson; }
    public static String lastExitNodesJson() { return lastExitNodesJson; }

    public static String selfIp() {
        try {
            String live = Mobile.selfIP();
            if (VpqnVpnPolicy.isValidVpqnSelfIpv4(live)) {
                lastKnownSelfIp = live;
                return live;
            }
        } catch (Throwable ignored) { }
        return lastKnownSelfIp;
    }

    public static boolean isTunAttached() {
        try { return Mobile.tunActive(); } catch (Throwable t) { return false; }
    }

    public static String tunName() {
        try { return Mobile.tunName(); } catch (Throwable t) { return ""; }
    }

    private static void ensureProcessHooks(Context app) {
        if (CRASH_LOG_SET.compareAndSet(false, true)) {
            try {
                File crashFile = new File(app.getFilesDir(), "vpqn-go-crash.log");
                Mobile.crashLog(crashFile.getAbsolutePath());
            } catch (Throwable ignored) { }
        }
        if (INTERFACE_LISTER_SET.compareAndSet(false, true)) {
            try {
                Mobile.setInterfaceLister(listSystemInterfaces());
            } catch (Throwable ignored) { }
        }
        if (CALLBACK_REGISTERED.compareAndSet(false, true)) {
            registerNetworkRoamCallback(app);
        }
    }

    public static synchronized boolean startUserspace(Context c) {
        Context app = c.getApplicationContext();
        ensureProcessHooks(app);
        VpqnVpnService.refreshBootstrapDns(app);

        if (nodeRunning) return true;

        String dir = VpqnPrefs.nodeDir(app).getAbsolutePath();
        String savedControlUrl = VpqnPrefs.controlUrl(app);
        String controlUrl = "";
        if (!savedControlUrl.isEmpty()) {
            controlUrl = VpqnInputPolicy.normalizeControlUrl(savedControlUrl, false);
            if (controlUrl == null) {
                VpqnPrefs.clearAuthKeyOnly(app);
                lastError = "Invalid coordinator URL configuration";
                Log.w(TAG, lastError);
                VpqnPrefs.changed();
                return false;
            }
        }
        // Consume PendingAuthSlot ONLY immediately before invoking Mobile.start.
        String authKey = VpqnPrefs.consumePendingAuthKey(app);
        String deviceName = VpqnPrefs.deviceName(app);

        try {
            Mobile.start(dir, controlUrl, authKey, deviceName, "");
            nodeRunning = true;
            lastError = "";
            VpqnPrefs.clearAuthKeyOnly(app);
            refreshTelemetrySync(app, false);
            VpqnPrefs.changed();
            return true;
        } catch (Exception e) {
            VpqnPrefs.clearAuthKeyOnly(app);
            lastError = VpqnErrorSanitizer.sanitize("start", e);
            nodeRunning = false;
            Log.w(TAG, lastError);
            VpqnPrefs.changed();
            return false;
        }
    }

    public static synchronized boolean attachSystemTun(Context c, int tunFd, int mtu, String selfIp) {
        Context app = c.getApplicationContext();
        ensureProcessHooks(app);
        VpqnVpnService.refreshBootstrapDns(app);
        String dir = VpqnPrefs.nodeDir(app).getAbsolutePath();
        String deviceName = VpqnPrefs.deviceName(app);
        try { Mobile.stop(); } catch (Throwable ignored) { }
        nodeRunning = false;
        try {
            Mobile.startWithTun(dir, "", "", deviceName, "", tunFd, mtu);
            nodeRunning = true;
            lastKnownSelfIp = VpqnVpnPolicy.isValidVpqnSelfIpv4(selfIp) ? selfIp : selfIp();
            lastError = "";
            refreshTelemetrySync(app, false);
            VpqnPrefs.changed();
            return true;
        } catch (Exception e) {
            lastError = VpqnErrorSanitizer.sanitize("start_tun", e);
            nodeRunning = false;
            Log.w(TAG, lastError);
            VpqnPrefs.changed();
            return false;
        }
    }

    public static synchronized void stopNode() {
        HEAL_GATE.reset();
        try { Mobile.stop(); } catch (Throwable ignored) { }
        nodeRunning = false;
        VpqnPrefs.changed();
    }

    public static synchronized void leaveAndForget(Context c) {
        Context app = c.getApplicationContext();
        HEAL_GATE.reset();
        String dir = VpqnPrefs.nodeDir(app).getAbsolutePath();
        try { Mobile.leave(); } catch (Throwable ignored) { }
        try { Mobile.stop(); } catch (Throwable ignored) { }
        try { Mobile.forget(dir); } catch (Throwable ignored) { }
        nodeRunning = false;
        lastKnownSelfIp = "";
        lastHealthJson = "";
        lastDevicesJson = "[]";
        lastDoctorJson = "[]";
        lastExitNodesJson = "[]";
        lastError = "";
        VpqnPrefs.clearIdentity(app);
    }

    public static void requestCoalescedHeal(Context c, String reason) {
        Context app = c.getApplicationContext();
        if (!HEAL_GATE.beginOrQueue(reason)) return;
        NET_EXEC.execute(() -> {
            String cur = reason;
            while (cur != null) {
                try {
                    if (nodeRunning) {
                        VpqnVpnService.refreshBootstrapDns(app);
                        Mobile.heal(cur);
                        refreshTelemetrySync(app, false);
                        if (VpqnVpnService.isActive()) {
                            VpqnVpnService.triggerDnsProbeNow(app, "heal_" + cur);
                        }
                    }
                } catch (Throwable t) {
                    Log.w(TAG, VpqnErrorSanitizer.sanitize("heal", t));
                }
                cur = HEAL_GATE.finishAndPollPending();
            }
            VpqnPrefs.changed();
        });
    }

    public static void refreshTelemetryAsync(Context c, boolean probePeers) {
        Context app = c.getApplicationContext();
        NET_EXEC.execute(() -> {
            refreshTelemetrySync(app, probePeers);
            VpqnPrefs.changed();
        });
    }

    public static void refreshTelemetrySync(Context app, boolean probePeers) {
        if (!nodeRunning) return;
        try {
            String ip = Mobile.selfIP();
            if (VpqnVpnPolicy.isValidVpqnSelfIpv4(ip)) lastKnownSelfIp = ip;
        } catch (Throwable ignored) { }
        try { lastHealthJson = nonNull(Mobile.healthJSON(), ""); } catch (Throwable ignored) { }
        try { lastDevicesJson = nonNull(Mobile.devicesJSON(probePeers), "[]"); } catch (Throwable ignored) { }
        try { lastDoctorJson = nonNull(Mobile.doctorJSON(), "[]"); } catch (Throwable ignored) { }
        try { lastExitNodesJson = nonNull(Mobile.exitNodesJSON(), "[]"); } catch (Throwable ignored) { }
    }

    public static void checkPeerPqAsync(Context c, String publicKey, String probeAddr) {
        if (probeAddr == null || probeAddr.isEmpty()) return;
        Context app = c.getApplicationContext();
        NET_EXEC.execute(() -> {
            try {
                String ans = Mobile.pqCheckJSON(probeAddr);
                long now = System.currentTimeMillis();
                VpqnStatusFormatter.PqCheck res = VpqnStatusFormatter.parsePqCheck(ans, now);
                Map<String, VpqnStatusFormatter.PqCheck> cache = VpqnStatusFormatter.parseCache(VpqnPrefs.pqCacheJson(app));
                if (publicKey != null && !publicKey.isEmpty()) {
                    cache.put(publicKey, res);
                    VpqnPrefs.setPqCacheJson(app, VpqnStatusFormatter.serializeCache(cache));
                }
                refreshTelemetrySync(app, false);
            } catch (Throwable t) {
                Log.w(TAG, VpqnErrorSanitizer.sanitize("pq_check", t));
            }
            VpqnPrefs.changed();
        });
    }

    public static void applyExitNodeAsync(Context c, String nodeIdOrName) {
        Context app = c.getApplicationContext();
        NET_EXEC.execute(() -> {
            try {
                Mobile.setExitNode(nodeIdOrName == null ? "" : nodeIdOrName);
                VpqnPrefs.setExitNode(app, nodeIdOrName);
                refreshTelemetrySync(app, false);
            } catch (Throwable t) {
                String safe = VpqnErrorSanitizer.sanitize("exit_node", t);
                lastError = safe;
                Log.w(TAG, safe);
            }
            VpqnPrefs.changed();
        });
    }

    private static void registerNetworkRoamCallback(Context app) {
        try {
            ConnectivityManager cm = app.getSystemService(ConnectivityManager.class);
            if (cm == null) return;
            cm.registerDefaultNetworkCallback(new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    onUnderlyingLinkEvent(app, cm, network, "network_available");
                }

                @Override
                public void onLinkPropertiesChanged(Network network, LinkProperties lp) {
                    onUnderlyingLinkEvent(app, cm, network, "link_properties_changed");
                }

                @Override
                public void onCapabilitiesChanged(Network network, NetworkCapabilities nc) {
                    if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return;
                    if (!VpqnVpnService.isActive() && !VpqnVpnService.isExternalVpnActive(app) && VpqnPrefs.userWanted(app)) {
                        VpqnVpnService.maybeStart(app, "vpn_slot_free");
                    }
                }
            });
        } catch (RuntimeException e) {
            Log.w(TAG, VpqnErrorSanitizer.sanitize("network_cb", e));
        }
    }

    private static void onUnderlyingLinkEvent(Context app, ConnectivityManager cm, Network network, String reason) {
        try {
            NetworkCapabilities nc = cm.getNetworkCapabilities(network);
            if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return;
            LinkProperties lp = cm.getLinkProperties(network);
            if (lp == null) return;
            List<String> addrs = new ArrayList<>();
            for (LinkAddress la : lp.getLinkAddresses()) {
                if (la != null && la.getAddress() != null) addrs.add(la.getAddress().getHostAddress());
            }
            List<String> dns = new ArrayList<>();
            for (InetAddress ia : lp.getDnsServers()) {
                if (ia != null && ia.getHostAddress() != null) dns.add(ia.getHostAddress());
            }
            String fp = VpqnRoamPolicy.linkFingerprint(lp.getInterfaceName(), addrs, dns);
            String prev = lastFingerprint;
            if (!fp.isEmpty()) lastFingerprint = fp;
            if (VpqnRoamPolicy.isMeaningfulLinkChange(prev, fp)) {
                requestCoalescedHeal(app, reason);
            } else if (nodeRunning) {
                VpqnVpnService.refreshBootstrapDns(app);
            }
        } catch (RuntimeException ignored) { }
    }

    private static InterfaceLister listSystemInterfaces() {
        return () -> {
            List<NetIfaces.If> ifs = new ArrayList<>();
            try {
                Enumeration<NetworkInterface> en = NetworkInterface.getNetworkInterfaces();
                while (en != null && en.hasMoreElements()) {
                    NetworkInterface ni = en.nextElement();
                    List<String> addrs = new ArrayList<>();
                    for (InterfaceAddress ia : ni.getInterfaceAddresses()) {
                        if (ia.getAddress() != null) {
                            addrs.add(ia.getAddress().getHostAddress() + "/" + ia.getNetworkPrefixLength());
                        }
                    }
                    ifs.add(new NetIfaces.If(
                            ni.getName(),
                            ni.getIndex(),
                            Math.max(1280, ni.getMTU()),
                            ni.isUp(),
                            false,
                            ni.isLoopback(),
                            ni.isPointToPoint(),
                            ni.supportsMulticast(),
                            addrs));
                }
            } catch (Exception ignored) { }
            return NetIfaces.format(ifs);
        };
    }

    private static String nonNull(String s, String def) {
        return s == null ? def : s;
    }
}
