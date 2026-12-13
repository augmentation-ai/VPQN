/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;

import com.augmentationai.vpqn.core.VpqnInputPolicy;
import com.augmentationai.vpqn.core.VpqnSplitDnsPolicy;

import java.io.File;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

/** App-private configuration and listener hub for the standalone VPQN client. */
public final class VpqnPrefs {
    private VpqnPrefs() {}

    private static final String PREF_NAME = "vpqn_standalone_prefs";
    private static final String K_CONTROL_URL = "control_url";
    private static final String K_AUTH_KEY = "auth_key";
    private static final String K_DEVICE_NAME = "device_name";
    private static final String K_SPLIT_DNS_IP = "split_dns_ip";
    private static final String K_SEARCH_DOMAIN = "search_domain";
    private static final String K_DOT_SNI = "dot_sni";
    private static final String K_USER_WANTED = "user_wanted";
    private static final String K_PERSISTENT_NOTIF = "persistent_notif";
    private static final String K_AUTO_DNS_FALLBACK = "auto_dns_fallback";
    private static final String K_EXIT_NODE = "exit_node";
    private static final String K_PQ_CACHE = "pq_cache";

    private static final CopyOnWriteArrayList<Runnable> LISTENERS = new CopyOnWriteArrayList<>();
    private static final VpqnInputPolicy.PendingAuthSlot PENDING_AUTH = new VpqnInputPolicy.PendingAuthSlot();
    private static final AtomicBoolean PENDING_RECONFIG = new AtomicBoolean(false);

    public static void addListener(Runnable r) {
        if (r != null) LISTENERS.addIfAbsent(r);
    }

    public static void removeListener(Runnable r) {
        if (r != null) LISTENERS.remove(r);
    }

    public static void changed() {
        for (Runnable r : LISTENERS) {
            try { r.run(); } catch (RuntimeException ignored) { }
        }
    }

    private static SharedPreferences sp(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
    }

    public static File nodeDir(Context c) {
        File d = new File(c.getApplicationContext().getFilesDir(), "vpqn-node");
        if (!d.exists()) d.mkdirs();
        return d;
    }

    public static String controlUrl(Context c) {
        return sp(c).getString(K_CONTROL_URL, "");
    }

    public static void setPendingAuthKey(String authKey) {
        PENDING_AUTH.set(authKey);
    }

    public static String consumePendingAuthKey(Context c) {
        // Purge any legacy persisted auth_key if present; never read back persisted plaintext secrets.
        sp(c).edit().remove(K_AUTH_KEY).apply();
        return PENDING_AUTH.consume();
    }

    public static boolean hasPendingAuthKey() {
        return !PENDING_AUTH.isEmpty();
    }

    public static void clearPendingAuthKey() {
        PENDING_AUTH.clear();
    }

    public static boolean consumePendingReconfig() {
        return PENDING_RECONFIG.getAndSet(false);
    }

    public static String authKey(Context c) {
        return PENDING_AUTH.consume();
    }

    public static String deviceName(Context c) {
        String saved = sp(c).getString(K_DEVICE_NAME, "");
        if (!saved.isEmpty()) return saved;
        String fallback = Build.MODEL != null && !Build.MODEL.trim().isEmpty() ? Build.MODEL : "android-node";
        return VpqnInputPolicy.normalizeDeviceName(fallback);
    }

    public static String splitDnsIp(Context c) {
        return sp(c).getString(K_SPLIT_DNS_IP, "");
    }

    public static String searchDomain(Context c) {
        return sp(c).getString(K_SEARCH_DOMAIN, "");
    }

    public static String dotSni(Context c) {
        return sp(c).getString(K_DOT_SNI, "");
    }

    public static VpqnSplitDnsPolicy.SplitDnsConfig splitDnsConfig(Context c) {
        return new VpqnSplitDnsPolicy.SplitDnsConfig(
                splitDnsIp(c),
                searchDomain(c),
                dotSni(c),
                searchDomain(c));
    }

    public static boolean userWanted(Context c) {
        return sp(c).getBoolean(K_USER_WANTED, false);
    }

    public static void setUserWanted(Context c, boolean wanted) {
        sp(c).edit().putBoolean(K_USER_WANTED, wanted).apply();
        changed();
    }

    public static boolean persistentNotification(Context c) {
        return sp(c).getBoolean(K_PERSISTENT_NOTIF, false);
    }

    public static void setPersistentNotification(Context c, boolean on) {
        sp(c).edit().putBoolean(K_PERSISTENT_NOTIF, on).apply();
        changed();
    }

    public static boolean autoDnsFallback(Context c) {
        return sp(c).getBoolean(K_AUTO_DNS_FALLBACK, true);
    }

    public static void setAutoDnsFallback(Context c, boolean on) {
        sp(c).edit().putBoolean(K_AUTO_DNS_FALLBACK, on).apply();
        changed();
    }

    public static String exitNode(Context c) {
        return sp(c).getString(K_EXIT_NODE, "");
    }

    public static void setExitNode(Context c, String nodeIdOrName) {
        sp(c).edit().putString(K_EXIT_NODE, nodeIdOrName == null ? "" : nodeIdOrName.trim()).apply();
        changed();
    }

    public static String pqCacheJson(Context c) {
        return sp(c).getString(K_PQ_CACHE, "{}");
    }

    public static void setPqCacheJson(Context c, String json) {
        sp(c).edit().putString(K_PQ_CACHE, json == null ? "{}" : json).apply();
    }

    public static boolean hasSavedConfig(Context c) {
        return !controlUrl(c).isEmpty() || hasDiskControlUrl(c);
    }

    public static boolean hasDiskControlUrl(Context c) {
        return new File(nodeDir(c), "control.url").exists();
    }

    public static boolean saveConfig(Context c, String controlUrl, String authKey, String deviceName,
                                     String splitDnsIp, String searchDomain, String dotSni) {
        String prevCtrl = controlUrl(c);
        String prevDev = deviceName(c);
        String prevDns = splitDnsIp(c);
        String prevDom = searchDomain(c);
        String prevSni = dotSni(c);

        String newCtrl = controlUrl == null ? prevCtrl : controlUrl.trim();
        String newDev = (deviceName != null && !deviceName.trim().isEmpty())
                ? VpqnInputPolicy.normalizeDeviceName(deviceName)
                : prevDev;
        String newDns = splitDnsIp == null ? prevDns : splitDnsIp.trim();
        String newDom = searchDomain == null ? prevDom : searchDomain.trim().toLowerCase();
        String newSni = dotSni == null ? prevSni : dotSni.trim().toLowerCase();

        boolean configChanged = !newCtrl.equals(prevCtrl)
                || !newDev.equals(prevDev)
                || !newDns.equals(prevDns)
                || !newDom.equals(prevDom)
                || !newSni.equals(prevSni);

        SharedPreferences.Editor ed = sp(c).edit();
        // Raw pre-auth keys must never be persisted to SharedPreferences.
        ed.remove(K_AUTH_KEY);
        if (controlUrl != null) ed.putString(K_CONTROL_URL, newCtrl);
        if (deviceName != null && !deviceName.trim().isEmpty()) {
            ed.putString(K_DEVICE_NAME, newDev);
        }
        if (splitDnsIp != null) ed.putString(K_SPLIT_DNS_IP, newDns);
        if (searchDomain != null) ed.putString(K_SEARCH_DOMAIN, newDom);
        if (dotSni != null) ed.putString(K_DOT_SNI, newSni);
        ed.apply();

        boolean hasKey = authKey != null && !authKey.trim().isEmpty();
        if (hasKey) {
            PENDING_AUTH.set(authKey);
        } else {
            PENDING_AUTH.clear();
        }
        if (configChanged || hasKey) {
            PENDING_RECONFIG.set(true);
        }
        changed();
        return configChanged || hasKey;
    }

    public static void clearAuthKeyOnly(Context c) {
        PENDING_AUTH.clear();
        PENDING_RECONFIG.set(false);
        sp(c).edit().remove(K_AUTH_KEY).apply();
    }

    public static void clearIdentity(Context c) {
        PENDING_AUTH.clear();
        PENDING_RECONFIG.set(false);
        sp(c).edit()
                .putBoolean(K_USER_WANTED, false)
                .remove(K_AUTH_KEY)
                .remove(K_EXIT_NODE)
                .apply();
        changed();
    }
}
