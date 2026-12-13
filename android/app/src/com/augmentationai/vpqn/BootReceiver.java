/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Restores user-enabled VPQN tunnel or idle persistent status notification on boot. */
public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) return;
        String action = intent.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            return;
        }
        Context app = context.getApplicationContext();
        if (VpqnPrefs.userWanted(app) && VpqnPrefs.hasSavedConfig(app)) {
            VpqnVpnService.maybeStart(app, "boot_restore");
        } else if (VpqnPrefs.persistentNotification(app)) {
            StatusNotification.refresh(app);
        }
    }
}
