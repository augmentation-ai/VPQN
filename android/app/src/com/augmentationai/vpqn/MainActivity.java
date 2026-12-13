/* SPDX-License-Identifier: AGPL-3.0-or-later */
package com.augmentationai.vpqn;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import com.augmentationai.vpqn.core.Json;
import com.augmentationai.vpqn.core.VpqnInputPolicy;
import com.augmentationai.vpqn.core.VpqnSplitDnsPolicy;
import com.augmentationai.vpqn.core.VpqnStatusFormatter;
import com.augmentationai.vpqn.core.VpqnVpnPolicy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Pure-native dashboard for the standalone VPQN client (zero WebView).
 * Provides 1-tap Connect/Disconnect, Control URL + pre-auth key / QR-paste enrollment,
 * live status (VPQN IP, P2P/DERP, DNS health, PQ X25519MLKEM768 badge), peer list,
 * exit node selector, and persistent notification toggle.
 */
public final class MainActivity extends Activity {
    private static final int REQ_VPN_CONSENT = 9001;
    private static final int REQ_POST_NOTIF = 9002;
    private static final long UI_REFRESH_INTERVAL_MS = 3_000L;

    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final Runnable prefsListener = () -> uiHandler.post(this::render);
    private final Runnable pollTicker = new Runnable() {
        @Override
        public void run() {
            if (VpqnNodeManager.isRunning()) {
                VpqnNodeManager.refreshTelemetryAsync(MainActivity.this, false);
            }
            render();
            uiHandler.postDelayed(this, UI_REFRESH_INTERVAL_MS);
        }
    };

    private TextView tvPqBadge;
    private TextView tvStateTitle;
    private TextView tvVpqnIp;
    private TextView tvTransport;
    private TextView tvDnsHealth;
    private TextView tvStatusDetail;
    private TextView tvPeersHeader;
    private Button btnConnect;
    private Button btnHeal;
    private Button btnExitNode;
    private EditText etControlUrl;
    private EditText etAuthKey;
    private EditText etDeviceName;
    private EditText etSplitDnsIp;
    private EditText etSearchDomain;
    private EditText etDotSni;
    private Switch swPersistentNotif;
    private Switch swAutoDnsFallback;
    private LinearLayout llPeersContainer;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        bindViews();
        loadSavedFields();
        handleEnrollIntent(getIntent());
        maybeRequestNotificationPermission();
        render();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleEnrollIntent(intent);
    }

    @Override
    protected void onStart() {
        super.onStart();
        VpqnPrefs.addListener(prefsListener);
        uiHandler.removeCallbacks(pollTicker);
        uiHandler.post(pollTicker);
    }

    @Override
    protected void onStop() {
        super.onStop();
        uiHandler.removeCallbacks(pollTicker);
        VpqnPrefs.removeListener(prefsListener);
    }

    @Override
    protected void onDestroy() {
        if (isFinishing()) {
            VpqnPrefs.clearPendingAuthKey();
        }
        super.onDestroy();
    }

    private void bindViews() {
        tvPqBadge = findViewById(R.id.tv_pq_badge);
        tvStateTitle = findViewById(R.id.tv_state_title);
        tvVpqnIp = findViewById(R.id.tv_vpqn_ip);
        tvTransport = findViewById(R.id.tv_transport);
        tvDnsHealth = findViewById(R.id.tv_dns_health);
        tvStatusDetail = findViewById(R.id.tv_status_detail);
        tvPeersHeader = findViewById(R.id.tv_peers_header);
        btnConnect = findViewById(R.id.btn_connect);
        btnHeal = findViewById(R.id.btn_heal);
        btnExitNode = findViewById(R.id.btn_exit_node);
        etControlUrl = findViewById(R.id.et_control_url);
        etAuthKey = findViewById(R.id.et_auth_key);
        etAuthKey.setSaveEnabled(false);
        etDeviceName = findViewById(R.id.et_device_name);
        etSplitDnsIp = findViewById(R.id.et_split_dns_ip);
        etSearchDomain = findViewById(R.id.et_search_domain);
        etDotSni = findViewById(R.id.et_dot_sni);
        swPersistentNotif = findViewById(R.id.sw_persistent_notif);
        swAutoDnsFallback = findViewById(R.id.sw_auto_dns_fallback);
        llPeersContainer = findViewById(R.id.ll_peers_container);

        btnConnect.setOnClickListener(v -> onToggleConnect());
        btnHeal.setOnClickListener(v -> {
            VpqnNodeManager.requestCoalescedHeal(this, "manual_heal");
            Toast.makeText(this, "Triggering path heal & DNS probe...", Toast.LENGTH_SHORT).show();
        });
        btnExitNode.setOnClickListener(v -> showExitNodeDialog());
        findViewById(R.id.btn_paste_qr).setOnClickListener(v -> pasteQrEnrollment());
        findViewById(R.id.btn_save_enroll).setOnClickListener(v -> saveAndJoin());
        findViewById(R.id.btn_leave_forget).setOnClickListener(v -> confirmForget());
        findViewById(R.id.btn_refresh_peers).setOnClickListener(v ->
                VpqnNodeManager.refreshTelemetryAsync(this, true));

        swPersistentNotif.setOnCheckedChangeListener((btn, isChecked) -> {
            VpqnPrefs.setPersistentNotification(this, isChecked);
            StatusNotification.refresh(this);
        });
        swAutoDnsFallback.setOnCheckedChangeListener((btn, isChecked) ->
                VpqnPrefs.setAutoDnsFallback(this, isChecked));
    }

    private void loadSavedFields() {
        etControlUrl.setText(VpqnPrefs.controlUrl(this));
        etDeviceName.setText(VpqnPrefs.deviceName(this));
        etSplitDnsIp.setText(VpqnPrefs.splitDnsIp(this));
        etSearchDomain.setText(VpqnPrefs.searchDomain(this));
        etDotSni.setText(VpqnPrefs.dotSni(this));
        swPersistentNotif.setChecked(VpqnPrefs.persistentNotification(this));
        swAutoDnsFallback.setChecked(VpqnPrefs.autoDnsFallback(this));
    }

    private boolean lastSaveChanged;

    private void onToggleConnect() {
        boolean currentlyWantedOrActive = VpqnVpnService.isActive() || VpqnPrefs.userWanted(this);
        if (currentlyWantedOrActive) {
            VpqnPrefs.clearPendingAuthKey();
            VpqnVpnService.stop(this, true);
            return;
        }
        if (!validateAndSaveFields(false)) {
            return;
        }
        startTunnelWithConsentCheck(lastSaveChanged);
    }

    private void saveAndJoin() {
        if (!validateAndSaveFields(true)) return;
        startTunnelWithConsentCheck(lastSaveChanged);
    }

    private boolean validateAndSaveFields(boolean showToast) {
        String rawCtrl = textOf(etControlUrl);
        String rawKey = textOf(etAuthKey);
        String rawName = textOf(etDeviceName);
        String rawDns = textOf(etSplitDnsIp);
        String rawDom = textOf(etSearchDomain);
        String rawSni = textOf(etDotSni);

        String normCtrl = VpqnInputPolicy.resolveControlUrlEdit(
                rawCtrl,
                VpqnPrefs.controlUrl(this),
                VpqnPrefs.hasDiskControlUrl(this),
                false);
        if (normCtrl == null) {
            etControlUrl.setError("Enter a valid https:// coordinator URL");
            return false;
        }
        if (!rawKey.isEmpty() && !VpqnInputPolicy.isValidAuthKey(rawKey)) {
            etAuthKey.setError("Invalid pre-auth key format");
            return false;
        }
        if (!rawDns.isEmpty() && !VpqnVpnPolicy.isValidVpqnSelfIpv4(rawDns)) {
            etSplitDnsIp.setError("Split-DNS IP must be inside 100.64.0.0/10");
            return false;
        }
        if (!rawDom.isEmpty() && !VpqnSplitDnsPolicy.isValidDomain(rawDom)) {
            etSearchDomain.setError("Enter a valid domain (e.g. mesh.example)");
            return false;
        }
        if (!rawSni.isEmpty() && !VpqnSplitDnsPolicy.isValidDomain(rawSni)) {
            etDotSni.setError("Enter a valid DoT SNI domain");
            return false;
        }

        lastSaveChanged = VpqnPrefs.saveConfig(this, normCtrl, rawKey, rawName, rawDns, rawDom, rawSni);
        if (!rawKey.isEmpty()) etAuthKey.setText("");
        if (showToast) {
            Toast.makeText(this, "Enrollment settings saved", Toast.LENGTH_SHORT).show();
        }
        return true;
    }

    private void startTunnelWithConsentCheck(boolean forceReconfigure) {
        Intent prepareIntent = VpnService.prepare(this);
        if (prepareIntent != null) {
            startActivityForResult(prepareIntent, REQ_VPN_CONSENT);
            return;
        }
        VpqnPrefs.setUserWanted(this, true);
        VpqnVpnService.start(this, forceReconfigure);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_CONSENT) {
            if (resultCode == RESULT_OK) {
                VpqnPrefs.setUserWanted(this, true);
                VpqnVpnService.start(this, true);
            } else {
                VpqnPrefs.clearAuthKeyOnly(this);
                Toast.makeText(this, "VPN permission declined", Toast.LENGTH_SHORT).show();
            }
            render();
        }
    }

    private void handleEnrollIntent(Intent intent) {
        if (intent == null) return;
        Uri data = intent.getData();
        // Clear URI intent data immediately so configuration changes/rotation never replay it.
        if (data != null) {
            intent.setData(null);
            if (Intent.ACTION_VIEW.equals(intent.getAction())) {
                intent.setAction(Intent.ACTION_MAIN);
            }
            setIntent(intent);
        }
        if (data != null
                && "vpqn".equalsIgnoreCase(data.getScheme())
                && "enroll".equalsIgnoreCase(data.getHost())) {
            final VpqnInputPolicy.EnrollPayload p = VpqnInputPolicy.parseEnrollmentInput(data.toString(), false);
            if (p == null) {
                Toast.makeText(this, "Could not parse VPQN invite URI", Toast.LENGTH_SHORT).show();
                return;
            }
            String coordDisplay = p.controlUrl.isEmpty() ? "(unchanged)" : p.controlUrl;
            new AlertDialog.Builder(this)
                    .setTitle("Import VPQN Enrollment?")
                    .setMessage("Replace current enrollment settings with incoming link?\n\nCoordinator: " + coordDisplay)
                    .setPositiveButton("Import", (d, w) -> applyParsedEnrollment(p))
                    .setNegativeButton("Cancel", null)
                    .show();
        }
    }

    private void pasteQrEnrollment() {
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        if (cm == null || !cm.hasPrimaryClip()) {
            Toast.makeText(this, "Clipboard empty", Toast.LENGTH_SHORT).show();
            return;
        }
        ClipData clip = cm.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0 || clip.getItemAt(0).getText() == null) {
            Toast.makeText(this, "Clipboard has no text", Toast.LENGTH_SHORT).show();
            return;
        }
        applyEnrollmentText(clip.getItemAt(0).getText().toString());
    }

    private void applyEnrollmentText(String raw) {
        VpqnInputPolicy.EnrollPayload p = VpqnInputPolicy.parseEnrollmentInput(raw, false);
        if (p == null) {
            Toast.makeText(this, "Could not parse VPQN invite/QR payload", Toast.LENGTH_SHORT).show();
            return;
        }
        applyParsedEnrollment(p);
    }

    private void applyParsedEnrollment(VpqnInputPolicy.EnrollPayload p) {
        // Atomic replacement of ALL enrollment fields prevents partial-overwrite pre-auth key exfiltration.
        etControlUrl.setText(p.controlUrl);
        etAuthKey.setText(p.authKey);
        if (p.authKey.isEmpty()) {
            VpqnPrefs.clearPendingAuthKey();
        }
        etDeviceName.setText(p.deviceName.isEmpty() ? VpqnPrefs.deviceName(this) : p.deviceName);
        etSplitDnsIp.setText(p.splitDnsIp);
        etSearchDomain.setText(p.searchDomain);
        etDotSni.setText(p.dotSni);
        Toast.makeText(this, "Imported enrollment payload", Toast.LENGTH_SHORT).show();
    }

    private void confirmForget() {
        new AlertDialog.Builder(this)
                .setTitle("Forget VPQN Node?")
                .setMessage("Disconnects the tunnel and wipes local coordinator keys from this device.")
                .setPositiveButton("Forget", (d, w) -> {
                    VpqnVpnService.stop(this, true);
                    VpqnNodeManager.leaveAndForget(this);
                    Toast.makeText(this, "Local node identity cleared", Toast.LENGTH_SHORT).show();
                    render();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showExitNodeDialog() {
        String raw = VpqnNodeManager.lastExitNodesJson();
        List<String> labels = new ArrayList<>();
        List<String> values = new ArrayList<>();
        labels.add("None (direct internet egress)");
        values.add("");
        try {
            Object parsed = Json.parse(raw);
            if (parsed instanceof List) {
                for (Object o : (List<?>) parsed) {
                    if (!(o instanceof Map)) continue;
                    @SuppressWarnings("unchecked")
                    Map<String, Object> m = (Map<String, Object>) o;
                    String name = Json.str(m, "name", "");
                    String id = Json.str(m, "id", name);
                    boolean online = Json.bool(m, "online", false);
                    if (!name.isEmpty()) {
                        labels.add(name + (online ? "" : " (offline)"));
                        values.add(id.isEmpty() ? name : id);
                    }
                }
            }
        } catch (RuntimeException ignored) { }

        new AlertDialog.Builder(this)
                .setTitle("Select Exit Node")
                .setItems(labels.toArray(new String[0]), (d, which) -> {
                    if (which >= 0 && which < values.size()) {
                        VpqnNodeManager.applyExitNodeAsync(this, values.get(which));
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void maybeRequestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, REQ_POST_NOTIF);
        }
    }

    private void render() {
        boolean wanted = VpqnPrefs.userWanted(this);
        boolean active = VpqnVpnService.isActive();
        boolean yielded = VpqnVpnService.isYielded();
        String selfIp = active ? VpqnVpnService.activeIp() : VpqnNodeManager.selfIp();

        Map<String, VpqnStatusFormatter.PqCheck> pqCache = VpqnStatusFormatter.parseCache(VpqnPrefs.pqCacheJson(this));
        List<VpqnStatusFormatter.PeerRow> peers = VpqnStatusFormatter.parsePeers(
                VpqnNodeManager.lastDevicesJson(), pqCache, System.currentTimeMillis());
        VpqnStatusFormatter.HealthCard card = VpqnStatusFormatter.summarize(
                VpqnNodeManager.lastHealthJson(), peers, active, yielded);

        tvStateTitle.setText(card.stateLabel);
        tvVpqnIp.setText("VPQN IP: " + (selfIp.isEmpty() ? "--" : selfIp));
        tvTransport.setText("Transport: " + card.transportSummary);
        tvPqBadge.setText(card.pqBadge);

        String dnsDetail = active
                ? VpqnSplitDnsPolicy.formatUiHealthDetail(VpqnVpnService.activeDnsMode(), VpqnPrefs.splitDnsConfig(this), VpqnVpnService.lastDnsProbe())
                : "Inactive";
        tvDnsHealth.setText("DNS: " + dnsDetail);

        String err = VpqnVpnService.lastError().isEmpty() ? VpqnNodeManager.lastError() : VpqnVpnService.lastError();
        tvStatusDetail.setText(VpqnVpnPolicy.statusSummary(
                wanted, active, yielded, wanted && !VpqnVpnService.isPrepared(this),
                selfIp, VpqnVpnService.activeTunName(), err, dnsDetail));

        btnConnect.setText((active || wanted) ? "Disconnect" : "Connect");
        btnExitNode.setText("Exit Node: " + (card.exitNode.isEmpty() ? "None" : card.exitNode));

        renderPeers(peers);
    }

    private void renderPeers(List<VpqnStatusFormatter.PeerRow> peers) {
        tvPeersHeader.setText("Mesh Peers (" + peers.size() + ")");
        llPeersContainer.removeAllViews();
        if (peers.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("No peers yet. Save your coordinator URL + key and tap Connect.");
            empty.setTextColor(Color.parseColor("#99A7C2"));
            empty.setTextSize(12f);
            llPeersContainer.addView(empty);
            return;
        }
        for (VpqnStatusFormatter.PeerRow p : peers) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(16, 12, 16, 12);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.setMargins(0, 0, 0, 8);
            row.setLayoutParams(lp);
            row.setBackgroundResource(R.drawable.input_bg);

            TextView line1 = new TextView(this);
            line1.setText(p.name + "  [" + p.pqBadgeLabel() + "]");
            line1.setTextColor(p.pqVerified ? Color.parseColor("#10B981") : Color.parseColor("#F3F6FC"));
            line1.setTextSize(13f);

            TextView line2 = new TextView(this);
            line2.setText((p.ip.isEmpty() ? "--" : p.ip) + " · " + p.transportLabel());
            line2.setTextColor(Color.parseColor("#99A7C2"));
            line2.setTextSize(12f);

            row.addView(line1);
            row.addView(line2);
            if (!p.self && p.online && !p.probeAddr.isEmpty()) {
                row.setOnClickListener(v -> {
                    Toast.makeText(this, "Running X25519MLKEM768 handshake probe to " + p.name, Toast.LENGTH_SHORT).show();
                    VpqnNodeManager.checkPeerPqAsync(this, p.publicKey, p.probeAddr);
                });
            }
            llPeersContainer.addView(row);
        }
    }

    private static String textOf(EditText et) {
        return et.getText() == null ? "" : et.getText().toString().trim();
    }
}
