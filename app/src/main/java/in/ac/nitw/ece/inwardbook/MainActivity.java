package in.ac.nitw.ece.inwardbook;

import android.annotation.SuppressLint;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Main Activity hosting the offline ruled-register UI backed by native Android SQLite,
 * native A4 PdfDocument export, and native ZIP backup/restore.
 */
public class MainActivity extends AppCompatActivity {

    private WebView webView;
    private InwardDatabaseHelper db;
    private String pendingRestoreMode = "RESTORE_ARCHIVED";

    private final ActivityResultLauncher<String[]> zipPickerLauncher =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null) return;
                try {
                    JSONObject res = BackupManager.restoreFromUri(this, db, uri, pendingRestoreMode);
                    String js = "window.onRestoreComplete(" + JSONObject.quote(res.toString()) + ");";
                    webView.post(() -> webView.evaluateJavascript(js, null));
                } catch (Exception e) {
                    String err = "{\"ok\":false,\"error\":" + JSONObject.quote(e.getMessage()) + "}";
                    webView.post(() -> webView.evaluateJavascript("window.onRestoreComplete(" + JSONObject.quote(err) + ");", null));
                }
            });

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        db = new InwardDatabaseHelper(this);

        webView = new WebView(this);
        setContentView(webView);

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setAllowFileAccess(true);
        ws.setBuiltInZoomControls(false);

        webView.setWebViewClient(new WebViewClient());
        webView.addJavascriptInterface(new AndroidBridge(), "AndroidBridge");
        webView.loadUrl("file:///android_asset/www/index.html");
    }

    public class AndroidBridge {

        private String ok(Object data) {
            try {
                return new JSONObject().put("ok", true).put("data", data).toString();
            } catch (Exception e) {
                return "{\"ok\":false,\"error\":\"Serialization error\"}";
            }
        }

        private String fail(Exception e) {
            try {
                return new JSONObject().put("ok", false).put("error", e.getMessage() == null ? e.toString() : e.getMessage()).toString();
            } catch (Exception ignored) {
                return "{\"ok\":false,\"error\":\"Unknown error\"}";
            }
        }

        @JavascriptInterface
        public String getState() {
            try {
                JSONObject s = new JSONObject();
                String activeId = db.getActiveRegisterId();
                s.put("active_register", activeId != null ? db.getRegister(activeId) : JSONObject.NULL);
                s.put("all_registers", db.listRegisters(null));
                s.put("archived_registers", db.listRegisters("CLOSED"));
                s.put("pin_enabled", db.isPinEnabled());
                s.put("integrity_enabled", db.isIntegrityEnabled());
                String[] now = InwardDatabaseHelper.nowParts();
                s.put("current_date", now[0]);
                s.put("current_time", now[1]);
                return ok(s);
            } catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String createRegister(String lab, String faculty, String room) {
            try { return ok(db.createRegister(lab, faculty, room)); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String updateConfig(String registerId, String lab, String faculty, String room) {
            try { return ok(db.updateRegisterConfig(registerId, lab, faculty, room)); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String addEntry(String registerId, String desc, String person, String sigDataUrl) {
            try { return ok(db.addEntry(registerId, desc, person, sigDataUrl)); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String getEntries(String registerId, int offset, int limit) {
            try { return ok(db.getEntries(registerId, offset, limit, true)); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String addComment(long entryId, String text, String author) {
            try { db.addComment(entryId, text, author); return ok(true); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String strikeOffEntry(long entryId, String reason, String author) {
            try { db.strikeOffEntry(entryId, reason, author); return ok(true); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String searchEntries(String registerId, String filtersJson) {
            try { return ok(db.searchEntries(registerId, new JSONObject(filtersJson))); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String closeRegister(String registerId) {
            try { return ok(db.closeRegister(registerId)); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String verifyIntegrity(String registerId) {
            try { return ok(db.verifyRegisterIntegrity(registerId)); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String exportPdf(String registerId, String scope, int pageNum, String startDate, String endDate) {
            try {
                JSONArray entries = null;
                String subtitle = "Official Offline Laboratory Inward Register";
                if ("PAGE".equals(scope)) {
                    entries = db.getEntries(registerId, (pageNum - 1) * 10, 10, false);
                    subtitle = "Page " + pageNum + " Extract";
                } else if ("RANGE".equals(scope) && startDate != null && !startDate.isEmpty()) {
                    JSONArray all = db.getEntries(registerId, 0, 0, false);
                    entries = new JSONArray();
                    for (int i = 0; i < all.length(); i++) {
                        JSONObject e = all.getJSONObject(i);
                        String d = e.getString("entry_date");
                        if (d.compareTo(startDate) >= 0 && (endDate == null || endDate.isEmpty() || d.compareTo(endDate) <= 0)) {
                            entries.put(e);
                        }
                    }
                    subtitle = "Date Range: " + startDate + " to " + endDate;
                }
                String path = PdfExporter.exportToDownloads(MainActivity.this, db, registerId, entries, subtitle);
                return ok(path);
            } catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String backupZip(String registerId) {
            try {
                String rid = (registerId == null || registerId.isEmpty()) ? null : registerId;
                String path = BackupManager.createBackupToDownloads(MainActivity.this, db, rid);
                return ok(path);
            } catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public void pickZipToRestore(String mode) {
            pendingRestoreMode = mode;
            runOnUiThread(() -> zipPickerLauncher.launch(new String[]{"application/zip", "application/octet-stream", "*/*"}));
        }

        @JavascriptInterface
        public String setAdminPin(String newPin) {
            try { db.setAdminPin(newPin); return ok(true); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String disableAdminPin() {
            try { db.disableAdminPin(); return ok(true); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public boolean verifyAdminPin(String pin) {
            return db.verifyAdminPin(pin);
        }

        @JavascriptInterface
        public String setIntegrityEnabled(boolean enabled) {
            try {
                db.setSetting("integrity_enabled", enabled ? "1" : "0");
                db.logAudit(db.getActiveRegisterId(), null, "SECURITY_SETTING",
                        "SHA-256 integrity hashing " + (enabled ? "enabled" : "disabled") + ".", "Administrator");
                return ok(true);
            } catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public String getAuditTrail(String eventFilter) {
            try { return ok(db.getAuditTrail(eventFilter)); }
            catch (Exception e) { return fail(e); }
        }

        @JavascriptInterface
        public void exitApp() {
            runOnUiThread(MainActivity.this::finish);
        }
    }
}
