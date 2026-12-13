/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn;

import android.app.Notification;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.util.Log;

import com.augmentationai.vpqn.core.VpqnErrorSanitizer;
import com.augmentationai.vpqn.core.VpqnSplitDnsPolicy;
import com.augmentationai.vpqn.core.VpqnVpnPolicy;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import vpqn.mobile.Mobile;

/**
 * Standalone Android VpnService (targetSdk 35 FGS specialUse compliant):
 *   - Split-route ONLY 100.64.0.0/10 (NEVER 0.0.0.0/0).
 *   - Configurable Split-DNS + automatic fallback to 1.1.1.1 / 9.9.9.9 on :53 outage.
 *   - VpnService.protect(fd) registered with Go Mobile.setSocketProtector before tun0 bring-up.
 *   - Yields cleanly when another external VPN holds TRANSPORT_VPN.
 */
public final class VpqnVpnService extends VpnService {
    private static final String TAG = "vpqn-vpn";
    public static final String ACT_START = "com.augmentationai.vpqn.VPN_START";
    public static final String ACT_STOP = "com.augmentationai.vpqn.VPN_STOP";
    public static final String ACT_HEAL = "com.augmentationai.vpqn.VPN_HEAL";
    public static final String EXTRA_EXPLICIT_DISCONNECT = "explicit_disconnect";
    public static final String EXTRA_RECONFIGURE = "reconfigure";

    private static final ExecutorService WORK = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "vpqn-vpn-worker");
        t.setDaemon(true);
        return t;
    });
    private static final ScheduledExecutorService DNS_PROBE_EXEC = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "vpqn-dns-probe");
        t.setDaemon(true);
        return t;
    });
    private static final Object PROBE_LOCK = new Object();
    private static final AtomicBoolean PROBE_IN_FLIGHT = new AtomicBoolean(false);
    private static final AtomicInteger DNS_TX_SEQ = new AtomicInteger(0x3100);
    private static final VpqnSplitDnsPolicy.HealthTracker DNS_HEALTH = new VpqnSplitDnsPolicy.HealthTracker();
    private static ScheduledFuture<?> nextProbeFuture;

    static volatile VpqnVpnService instance;
    static volatile boolean active;
    static volatile String activeIp = "";
    static volatile String activeTunName = "";
    static volatile String lastError = "";
    static volatile boolean yieldedToExternalVpn;
    static volatile VpqnSplitDnsPolicy.DnsMode activeDnsMode = VpqnSplitDnsPolicy.DnsMode.SPLIT_PRIMARY;
    static volatile VpqnSplitDnsPolicy.ProbeSnapshot lastDnsProbe;

    public static boolean isActive() { return instance != null && active; }
    public static String activeIp() { return activeIp; }
    public static String activeTunName() { return activeTunName; }
    public static String lastError() { return lastError; }
    public static boolean isYielded() { return yieldedToExternalVpn; }
    public static VpqnSplitDnsPolicy.DnsMode activeDnsMode() { return activeDnsMode; }
    public static VpqnSplitDnsPolicy.ProbeSnapshot lastDnsProbe() { return lastDnsProbe; }

    public static boolean isExternalVpnActive(Context c) {
        if (c == null || isActive()) return false;
        try {
            ConnectivityManager cm = c.getApplicationContext().getSystemService(ConnectivityManager.class);
            if (cm == null) return false;
            Network[] nets = cm.getAllNetworks();
            if (nets == null) return false;
            for (Network n : nets) {
                NetworkCapabilities nc = cm.getNetworkCapabilities(n);
                if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return true;
            }
        } catch (RuntimeException ignored) { }
        return false;
    }

    public static boolean isPrepared(Context c) {
        if (c == null) return false;
        try {
            return VpnService.prepare(c.getApplicationContext()) == null;
        } catch (RuntimeException e) {
            return false;
        }
    }

    public static String collectUnderlayDnsCsv(Context c) {
        if (c == null) return "";
        List<String> found = new ArrayList<>();
        try {
            ConnectivityManager cm = c.getApplicationContext().getSystemService(ConnectivityManager.class);
            if (cm == null) return "";
            Network[] nets = cm.getAllNetworks();
            if (nets == null) return "";
            for (Network n : nets) {
                NetworkCapabilities nc = cm.getNetworkCapabilities(n);
                if (nc == null) continue;
                if (nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                if (!nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
                LinkProperties lp = cm.getLinkProperties(n);
                if (lp == null) continue;
                for (InetAddress ia : lp.getDnsServers()) {
                    if (ia != null && ia.getHostAddress() != null) found.add(ia.getHostAddress());
                }
            }
        } catch (RuntimeException ignored) { }
        return VpqnVpnPolicy.filterUnderlayDnsCsv(found);
    }

    public static void refreshBootstrapDns(Context c) {
        if (c == null) return;
        try { Mobile.setBootstrapDNS(collectUnderlayDnsCsv(c)); } catch (Throwable ignored) { }
    }

    public static void triggerDnsProbeNow(Context c, String reason) {
        if (c == null || !isActive()) return;
        scheduleDnsProbe(c.getApplicationContext(), 250L, reason == null ? "manual" : reason);
    }

    private static void scheduleDnsProbe(Context app, long delayMs, String reason) {
        if (!VpqnPrefs.autoDnsFallback(app)) return;
        VpqnSplitDnsPolicy.SplitDnsConfig cfg = VpqnPrefs.splitDnsConfig(app);
        if (!cfg.hasSplitDns()) return;
        synchronized (PROBE_LOCK) {
            if (nextProbeFuture != null) {
                nextProbeFuture.cancel(false);
                nextProbeFuture = null;
            }
            if (!isActive()) return;
            nextProbeFuture = DNS_PROBE_EXEC.schedule(
                    () -> runDnsHealthProbe(app, reason),
                    Math.max(0L, delayMs),
                    TimeUnit.MILLISECONDS);
        }
    }

    private static void cancelScheduledDnsProbes() {
        synchronized (PROBE_LOCK) {
            if (nextProbeFuture != null) {
                nextProbeFuture.cancel(false);
                nextProbeFuture = null;
            }
        }
        DNS_HEALTH.reset();
        activeDnsMode = VpqnSplitDnsPolicy.DnsMode.SPLIT_PRIMARY;
        lastDnsProbe = null;
    }

    private static boolean isScreenInteractive(Context app) {
        try {
            PowerManager pm = app.getSystemService(PowerManager.class);
            return pm == null || pm.isInteractive();
        } catch (RuntimeException ignored) {
            return true;
        }
    }

    private static void runDnsHealthProbe(Context app, String reason) {
        if (!isActive()) return;
        VpqnSplitDnsPolicy.SplitDnsConfig cfg = VpqnPrefs.splitDnsConfig(app);
        if (!cfg.hasSplitDns() || cfg.probeQname.isEmpty()) return;
        if (!PROBE_IN_FLIGHT.compareAndSet(false, true)) return;
        try {
            long nowMs = System.currentTimeMillis();
            int txId = DNS_TX_SEQ.incrementAndGet() & 0xFFFF;
            if (txId == 0) txId = 1;

            long rtt53 = VpqnSplitDnsPolicy.probeUdpDns(
                    cfg.splitDnsHost, VpqnSplitDnsPolicy.SPLIT_DNS_PORT, cfg.probeQname, txId, VpqnSplitDnsPolicy.PROBE_TIMEOUT_MS);
            if (rtt53 < 0L) {
                rtt53 = VpqnSplitDnsPolicy.probeTcpDns(
                        cfg.splitDnsHost, VpqnSplitDnsPolicy.SPLIT_DNS_PORT, cfg.probeQname, (txId + 1) & 0xFFFF, VpqnSplitDnsPolicy.PROBE_TIMEOUT_MS);
            }
            boolean dns53Ok = rtt53 >= 0L;

            boolean dotOk = false;
            long dotRtt = 0L;
            String dotProto = "";
            String err = dns53Ok ? "" : "dns53_unreachable";
            if (cfg.hasDotConfig()) {
                DotResult dr = probeDot853(cfg.splitDnsHost, VpqnSplitDnsPolicy.SPLIT_DOT_PORT, cfg.dotSni);
                dotOk = dr.ok;
                dotRtt = dr.rttMs;
                dotProto = dr.proto;
                if (dns53Ok && !dr.ok && !dr.err.isEmpty()) err = dr.err;
            }

            VpqnSplitDnsPolicy.ProbeSnapshot snap = new VpqnSplitDnsPolicy.ProbeSnapshot(
                    dns53Ok, dns53Ok ? rtt53 : 0L, dotOk, dotOk ? dotRtt : 0L, dotProto, err, nowMs);
            lastDnsProbe = snap;

            VpqnSplitDnsPolicy.Transition tr = DNS_HEALTH.recordProbe(snap, nowMs);
            if (tr.shouldReapplyTun && isActive() && VpqnPrefs.autoDnsFallback(app)) {
                VpqnVpnService svc = instance;
                if (svc != null) {
                    WORK.execute(() -> svc.reapplyDnsModeLocked(tr.mode));
                }
            }
            VpqnPrefs.changed();
            if (isActive()) {
                long nextDelay = VpqnSplitDnsPolicy.nextProbeDelayMs(DNS_HEALTH.mode(), isScreenInteractive(app));
                scheduleDnsProbe(app, nextDelay, "periodic_" + reason);
            }
        } catch (Throwable t) {
            Log.w(TAG, VpqnErrorSanitizer.sanitize("dns_probe", t));
        } finally {
            PROBE_IN_FLIGHT.set(false);
        }
    }

    private static final class DotResult {
        final boolean ok; final long rttMs; final String proto; final String err;
        DotResult(boolean ok, long rttMs, String proto, String err) {
            this.ok = ok; this.rttMs = rttMs; this.proto = proto; this.err = err;
        }
    }

    private static DotResult probeDot853(String host, int port, String sni) {
        if (!VpqnSplitDnsPolicy.isValidDotProbeConfig(host, port, sni)) {
            return new DotResult(false, 0L, "", "dot_config_invalid");
        }
        long startNs = System.nanoTime();
        Socket raw = null;
        SSLSocket ssl = null;
        try {
            raw = new Socket();
            raw.connect(new InetSocketAddress(InetAddress.getByName(host), port), VpqnSplitDnsPolicy.PROBE_TIMEOUT_MS);
            raw.setSoTimeout(VpqnSplitDnsPolicy.PROBE_TIMEOUT_MS);
            SSLSocketFactory sf = (SSLSocketFactory) SSLSocketFactory.getDefault();
            ssl = (SSLSocket) sf.createSocket(raw, sni, port, true);
            SSLParameters params = ssl.getSSLParameters();
            params.setServerNames(Collections.singletonList(new SNIHostName(sni)));
            params.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(params);
            ssl.startHandshake();
            String proto = ssl.getSession() != null ? ssl.getSession().getProtocol() : "TLS";
            return new DotResult(true, Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L), proto, "");
        } catch (Exception e) {
            return new DotResult(false, 0L, "", "dot853_" + e.getClass().getSimpleName());
        } finally {
            if (ssl != null) { try { ssl.close(); } catch (Exception ignored) { } }
            else if (raw != null) { try { raw.close(); } catch (Exception ignored) { } }
        }
    }

    public static boolean maybeStart(Context c, String reason) {
        if (c == null) return false;
        Context app = c.getApplicationContext();
        if (!VpqnPrefs.userWanted(app) || !VpqnPrefs.hasSavedConfig(app)) return false;
        start(app);
        return true;
    }

    public static void start(Context c) {
        start(c, false);
    }

    public static void start(Context c, boolean reconfigure) {
        if (c == null) return;
        Context app = c.getApplicationContext();
        Intent i = new Intent(app, VpqnVpnService.class).setAction(ACT_START);
        if (reconfigure) {
            i.putExtra(EXTRA_RECONFIGURE, true);
        }
        try {
            app.startForegroundService(i);
        } catch (RuntimeException e) {
            lastError = VpqnErrorSanitizer.sanitize("fgs_start", e);
            Log.w(TAG, lastError);
            VpqnPrefs.changed();
        }
    }

    public static void stop(Context c, boolean explicitDisconnect) {
        if (c == null) return;
        Context app = c.getApplicationContext();
        if (explicitDisconnect) VpqnPrefs.setUserWanted(app, false);
        if (!isActive() && instance == null) {
            active = false;
            activeIp = "";
            activeTunName = "";
            cancelScheduledDnsProbes();
            if (explicitDisconnect) VpqnNodeManager.stopNode();
            try { Mobile.setSocketProtector(null); } catch (Throwable ignored) { }
            StatusNotification.refresh(app);
            VpqnPrefs.changed();
            return;
        }
        Intent i = new Intent(app, VpqnVpnService.class).setAction(ACT_STOP);
        i.putExtra(EXTRA_EXPLICIT_DISCONNECT, explicitDisconnect);
        try {
            app.startService(i);
        } catch (RuntimeException e) {
            WORK.execute(() -> {
                if (explicitDisconnect) VpqnNodeManager.stopNode();
                active = false;
                StatusNotification.refresh(app);
            });
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        StatusNotification.ensureChannel(this);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACT_START : intent.getAction();
        Notification n = StatusNotification.build(this);
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(StatusNotification.ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(StatusNotification.ID, n);
        }
        if (ACT_STOP.equals(action)) {
            boolean explicit = intent != null && intent.getBooleanExtra(EXTRA_EXPLICIT_DISCONNECT, true);
            if (explicit) VpqnPrefs.setUserWanted(this, false);
            WORK.execute(() -> teardownLocked(!explicit));
            return START_NOT_STICKY;
        }
        if (ACT_HEAL.equals(action)) {
            VpqnNodeManager.requestCoalescedHeal(this, "notification_heal");
            return START_STICKY;
        }
        final boolean forceReconfigure = intent != null && intent.getBooleanExtra(EXTRA_RECONFIGURE, false);
        WORK.execute(() -> bringUpLocked(forceReconfigure));
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        Log.i(TAG, "onRevoke: yielding cleanly to external VPN");
        yieldedToExternalVpn = true;
        WORK.execute(() -> teardownLocked(true));
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        cancelScheduledDnsProbes();
        if (active) {
            active = false;
            activeIp = "";
            activeTunName = "";
            try { Mobile.setSocketProtector(null); } catch (Throwable ignored) { }
        }
        if (instance == this) instance = null;
        super.onDestroy();
        StatusNotification.refresh(this);
        VpqnPrefs.changed();
    }

    private void bringUpLocked(boolean forceReconfigure) {
        Context app = getApplicationContext();
        if (!VpqnPrefs.userWanted(app) || !VpqnPrefs.hasSavedConfig(app)) {
            teardownLocked(false);
            return;
        }

        boolean pendingReconfig = forceReconfigure || VpqnPrefs.consumePendingReconfig();
        boolean runningOrActive = VpqnNodeManager.isRunning() || active;
        if (VpqnVpnPolicy.shouldRestartForConfigChange(runningOrActive, pendingReconfig, VpqnPrefs.hasPendingAuthKey())) {
            Log.i(TAG, "Restarting VPQN node and rebuilding TUN for updated configuration");
            active = false;
            activeIp = "";
            activeTunName = "";
            cancelScheduledDnsProbes();
            VpqnNodeManager.stopNode();
        } else if (runningOrActive) {
            // Re-affirm running non-reconfigured invocation consumes pending flags safely.
        }

        // Phase 1: Ensure embedded Go node is running so we have an assigned 100.64.0.0/10 IP.
        if (!VpqnNodeManager.isRunning() || !VpqnVpnPolicy.isValidVpqnSelfIpv4(VpqnNodeManager.selfIp())) {
            if (!VpqnNodeManager.startUserspace(app)) {
                lastError = VpqnNodeManager.lastError();
                stopForegroundSafely(app);
                stopSelf();
                return;
            }
        }

        String selfIp = VpqnNodeManager.selfIp();
        boolean externalVpn = isExternalVpnActive(app);
        boolean prepared = isPrepared(app);
        if (!VpqnVpnPolicy.shouldStartSystemTunnel(
                VpqnPrefs.hasSavedConfig(app),
                VpqnPrefs.userWanted(app),
                prepared,
                externalVpn,
                selfIp)) {
            yieldedToExternalVpn = externalVpn;
            if (!prepared) lastError = "Android VPN permission required";
            else if (!VpqnVpnPolicy.isValidVpqnSelfIpv4(selfIp)) lastError = "Waiting for coordinator mesh IP";
            else lastError = "";
            active = false;
            stopForegroundSafely(app);
            stopSelf();
            StatusNotification.refresh(app);
            VpqnPrefs.changed();
            return;
        }

        if (active && selfIp.equals(activeIp) && VpqnNodeManager.isTunAttached()) {
            refreshBootstrapDns(app);
            VpqnNodeManager.refreshTelemetrySync(app, false);
            StatusNotification.refresh(app);
            VpqnPrefs.changed();
            return;
        }

        // Phase 2: Register VpnService.protect(fd) BEFORE establishing tun0, then attach TUN fd.
        refreshBootstrapDns(app);
        try {
            Mobile.setSocketProtector(fd -> {
                VpqnVpnService svc = instance;
                return svc != null && fd > 0 && fd <= Integer.MAX_VALUE && svc.protect((int) fd);
            });
        } catch (Throwable t) {
            lastError = VpqnErrorSanitizer.sanitize("socket_protect", t);
            Log.w(TAG, lastError);
            stopForegroundSafely(app);
            stopSelf();
            return;
        }

        DNS_HEALTH.reset();
        VpqnSplitDnsPolicy.DnsMode initMode = VpqnSplitDnsPolicy.DnsMode.SPLIT_PRIMARY;
        ParcelFileDescriptor pfd = establishTun(selfIp, initMode);
        if (pfd == null) {
            lastError = "VPN interface busy or consent revoked";
            try { Mobile.setSocketProtector(null); } catch (Throwable ignored) { }
            stopForegroundSafely(app);
            stopSelf();
            return;
        }
        int tunFd = pfd.detachFd();
        if (!VpqnNodeManager.attachSystemTun(app, tunFd, VpqnVpnPolicy.TUN_MTU, selfIp)) {
            closeDetachedFd(tunFd);
            active = false;
            lastError = VpqnNodeManager.lastError();
            stopForegroundSafely(app);
            stopSelf();
            return;
        }

        String exitNodeNotice = "";
        String exitNode = VpqnPrefs.exitNode(app);
        if (!exitNode.isEmpty()) {
            try {
                Mobile.setExitNode(exitNode);
            } catch (Throwable t) {
                exitNodeNotice = VpqnErrorSanitizer.sanitize("exit_node", t);
                Log.w(TAG, exitNodeNotice);
                VpqnNodeManager.recordNonFatalError(exitNodeNotice);
            }
        }

        active = true;
        activeIp = selfIp;
        activeTunName = VpqnNodeManager.tunName();
        activeDnsMode = initMode;
        lastDnsProbe = null;
        lastError = exitNodeNotice;
        yieldedToExternalVpn = false;
        scheduleDnsProbe(app, VpqnSplitDnsPolicy.INITIAL_COLD_START_DELAY_MS, "cold_start");
        StatusNotification.refresh(app);
        VpqnPrefs.changed();
    }

    private void reapplyDnsModeLocked(VpqnSplitDnsPolicy.DnsMode targetMode) {
        Context app = getApplicationContext();
        if (!active || targetMode == null || targetMode == activeDnsMode) return;
        String selfIp = VpqnVpnPolicy.isValidVpqnSelfIpv4(activeIp) ? activeIp : VpqnNodeManager.selfIp();
        if (!VpqnVpnPolicy.isValidVpqnSelfIpv4(selfIp)) {
            DNS_HEALTH.syncActiveModeOnReapplyFailure(activeDnsMode, System.currentTimeMillis());
            return;
        }
        ParcelFileDescriptor pfd = establishTun(selfIp, targetMode);
        if (pfd == null) {
            DNS_HEALTH.syncActiveModeOnReapplyFailure(activeDnsMode, System.currentTimeMillis());
            return;
        }
        int tunFd = pfd.detachFd();
        if (!VpqnNodeManager.attachSystemTun(app, tunFd, VpqnVpnPolicy.TUN_MTU, selfIp)) {
            closeDetachedFd(tunFd);
            DNS_HEALTH.syncActiveModeOnReapplyFailure(activeDnsMode, System.currentTimeMillis());
            return;
        }
        activeDnsMode = targetMode;
        activeTunName = VpqnNodeManager.tunName();
        StatusNotification.refresh(app);
        VpqnPrefs.changed();
    }

    private ParcelFileDescriptor establishTun(String selfIp, VpqnSplitDnsPolicy.DnsMode dnsMode) {
        if (!VpqnVpnPolicy.isValidVpqnSelfIpv4(selfIp)) return null;
        if (!VpqnVpnPolicy.isAllowedOverlayRoute(VpqnVpnPolicy.OVERLAY_ROUTE_PREFIX, VpqnVpnPolicy.OVERLAY_ROUTE_PREFIX_LEN)) {
            return null;
        }
        Context app = getApplicationContext();
        VpqnSplitDnsPolicy.SplitDnsConfig cfg = VpqnPrefs.splitDnsConfig(app);
        try {
            Builder b = new Builder();
            b.setSession("VPQN Mesh");
            b.setMtu(VpqnVpnPolicy.TUN_MTU);
            b.addAddress(selfIp, VpqnVpnPolicy.SELF_IP_PREFIX_LEN);
            b.addRoute(VpqnVpnPolicy.OVERLAY_ROUTE_PREFIX, VpqnVpnPolicy.OVERLAY_ROUTE_PREFIX_LEN);
            for (String dnsServer : VpqnSplitDnsPolicy.resolveDnsServers(dnsMode, cfg)) {
                b.addDnsServer(dnsServer);
            }
            if (dnsMode != VpqnSplitDnsPolicy.DnsMode.PUBLIC_FALLBACK && !cfg.searchDomain.isEmpty()) {
                b.addSearchDomain(cfg.searchDomain);
            }
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);
            b.setUnderlyingNetworks(null);
            return b.establish();
        } catch (RuntimeException e) {
            lastError = VpqnErrorSanitizer.sanitize("vpn_establish", e);
            Log.w(TAG, lastError);
            return null;
        }
    }

    private static void closeDetachedFd(int fd) {
        if (fd < 0) return;
        try {
            ParcelFileDescriptor.adoptFd(fd).close();
        } catch (Throwable ignored) { }
    }

    private void teardownLocked(boolean fallbackToUserspace) {
        Context app = getApplicationContext();
        active = false;
        activeIp = "";
        activeTunName = "";
        cancelScheduledDnsProbes();
        if (fallbackToUserspace && VpqnPrefs.userWanted(app)) {
            VpqnNodeManager.stopNode();
            VpqnNodeManager.startUserspace(app);
        } else {
            try { Mobile.setSocketProtector(null); } catch (Throwable ignored) { }
            VpqnNodeManager.stopNode();
        }
        stopForegroundSafely(app);
        stopSelf();
        StatusNotification.refresh(app);
        VpqnPrefs.changed();
    }

    private void stopForegroundSafely(Context app) {
        try {
            boolean keep = VpqnPrefs.persistentNotification(app);
            stopForeground(keep ? STOP_FOREGROUND_DETACH : STOP_FOREGROUND_REMOVE);
        } catch (RuntimeException ignored) { }
    }
}
