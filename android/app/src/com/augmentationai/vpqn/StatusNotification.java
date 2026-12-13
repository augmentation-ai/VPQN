/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

import com.augmentationai.vpqn.core.VpqnSplitDnsPolicy;
import com.augmentationai.vpqn.core.VpqnVpnPolicy;

/** Single unified status notification for active VPN FGS and optional idle persistence. */
public final class StatusNotification {
    private StatusNotification() {}

    public static final int ID = 4101;
    public static final String CHANNEL_ID = "vpqn_tunnel_status";

    public static void ensureChannel(Context c) {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager nm = c.getApplicationContext().getSystemService(NotificationManager.class);
        if (nm == null) return;
        NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID,
                "VPQN Mesh Status",
                NotificationManager.IMPORTANCE_LOW);
        ch.setDescription("Post-quantum mesh tunnel status and quick toggle actions");
        ch.setShowBadge(false);
        nm.createNotificationChannel(ch);
    }

    public static Notification build(Context c) {
        Context app = c.getApplicationContext();
        ensureChannel(app);

        boolean active = VpqnVpnService.isActive();
        boolean wanted = VpqnPrefs.userWanted(app);
        boolean yielded = VpqnVpnService.isYielded();
        String selfIp = VpqnVpnService.activeIp();
        if (selfIp.isEmpty()) selfIp = VpqnNodeManager.selfIp();

        String title;
        if (active) {
            title = "VPQN Connected · " + (selfIp.isEmpty() ? "TUN Active" : selfIp);
        } else if (yielded) {
            title = "VPQN Yielded to External VPN";
        } else if (wanted) {
            title = "VPQN Connecting...";
        } else {
            title = "VPQN Disconnected";
        }

        String dnsDetail = VpqnSplitDnsPolicy.formatUiHealthDetail(
                VpqnVpnService.activeDnsMode(),
                VpqnPrefs.splitDnsConfig(app),
                VpqnVpnService.lastDnsProbe());
        String body = VpqnVpnPolicy.statusSummary(
                wanted,
                active,
                yielded,
                wanted && !VpqnVpnService.isPrepared(app),
                selfIp,
                VpqnVpnService.activeTunName(),
                VpqnVpnService.lastError(),
                dnsDetail);

        Intent openIntent = new Intent(app, MainActivity.class)
                .setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent openPi = PendingIntent.getActivity(
                app, 0, openIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification.Builder b = (Build.VERSION.SDK_INT >= 26)
                ? new Notification.Builder(app, CHANNEL_ID)
                : new Notification.Builder(app);

        b.setSmallIcon(R.drawable.ic_vpqn)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setContentIntent(openPi)
                .setOngoing(active || VpqnPrefs.persistentNotification(app))
                .setOnlyAlertOnce(true);

        if (active || wanted) {
            Intent stopIntent = new Intent(app, VpqnVpnService.class).setAction(VpqnVpnService.ACT_STOP);
            stopIntent.putExtra(VpqnVpnService.EXTRA_EXPLICIT_DISCONNECT, true);
            PendingIntent stopPi = PendingIntent.getService(
                    app, 1, stopIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            b.addAction(new Notification.Action.Builder(null, "Disconnect", stopPi).build());

            Intent healIntent = new Intent(app, VpqnVpnService.class).setAction(VpqnVpnService.ACT_HEAL);
            PendingIntent healPi = PendingIntent.getService(
                    app, 2, healIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            b.addAction(new Notification.Action.Builder(null, "Heal", healPi).build());
        } else {
            Intent startIntent = new Intent(app, VpqnVpnService.class).setAction(VpqnVpnService.ACT_START);
            PendingIntent startPi = PendingIntent.getService(
                    app, 3, startIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            b.addAction(new Notification.Action.Builder(null, "Connect", startPi).build());
        }

        return b.build();
    }

    public static void refresh(Context c) {
        Context app = c.getApplicationContext();
        NotificationManager nm = app.getSystemService(NotificationManager.class);
        if (nm == null) return;
        boolean show = VpqnVpnPolicy.shouldShowStatusNotification(
                VpqnVpnService.isActive(),
                VpqnPrefs.userWanted(app),
                VpqnPrefs.persistentNotification(app));
        if (show) {
            try { nm.notify(ID, build(app)); } catch (SecurityException ignored) { }
        } else {
            nm.cancel(ID);
        }
    }
}
