package in.ac.nitw.ece.inwardbook;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * Portable Offline ZIP Backup & Validated Restore Manager.
 * Packages database.json, manifest.json, integrity.json, and signatures/*.png.
 */
public class BackupManager {

    public static String createBackupToDownloads(Context ctx, InwardDatabaseHelper dbHelper, String registerId) throws Exception {
        SQLiteDatabase db = dbHelper.getReadableDatabase();
        String[] now = InwardDatabaseHelper.nowParts();

        JSONArray regs = queryToJsonArray(db, registerId == null ? "SELECT * FROM registers ORDER BY register_number ASC"
                : "SELECT * FROM registers WHERE register_id = ?", registerId == null ? null : new String[]{registerId});
        JSONArray entries = queryToJsonArray(db, registerId == null ? "SELECT * FROM entries ORDER BY register_id, serial_number"
                : "SELECT * FROM entries WHERE register_id = ? ORDER BY serial_number", registerId == null ? null : new String[]{registerId});
        JSONArray comments = queryToJsonArray(db, registerId == null ? "SELECT * FROM comments ORDER BY comment_id"
                : "SELECT * FROM comments WHERE register_id = ? ORDER BY comment_id", registerId == null ? null : new String[]{registerId});
        JSONArray audits = queryToJsonArray(db, registerId == null ? "SELECT * FROM audit_trail ORDER BY audit_id"
                : "SELECT * FROM audit_trail WHERE register_id = ? ORDER BY audit_id", registerId == null ? null : new String[]{registerId});

        JSONObject dbJson = new JSONObject();
        dbJson.put("registers", regs);
        dbJson.put("entries", entries);
        dbJson.put("comments", comments);
        dbJson.put("audit_trail", audits);
        byte[] dbBytes = dbJson.toString(2).getBytes(StandardCharsets.UTF_8);

        JSONObject manifest = new JSONObject();
        manifest.put("application", "ECE LAB INWARD BOOK – NIT WARANGAL");
        manifest.put("backup_format_version", "1.0");
        manifest.put("created_date", now[0]);
        manifest.put("created_time", now[1]);
        manifest.put("register_count", regs.length());
        manifest.put("entry_count", entries.length());
        manifest.put("comment_count", comments.length());
        byte[] manifestBytes = manifest.toString(2).getBytes(StandardCharsets.UTF_8);

        JSONObject integrity = new JSONObject();
        integrity.put("algorithm", "SHA-256");
        integrity.put("database_json_sha256", InwardDatabaseHelper.sha256Hex(dbBytes));
        integrity.put("manifest_json_sha256", InwardDatabaseHelper.sha256Hex(manifestBytes));
        byte[] integrityBytes = integrity.toString(2).getBytes(StandardCharsets.UTF_8);

        String filename = "ECE_LAB_BACKUP_" + now[0].replace("-", "") + ".zip";
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            writeZipEntry(zos, "manifest.json", manifestBytes);
            writeZipEntry(zos, "database.json", dbBytes);
            writeZipEntry(zos, "integrity.json", integrityBytes);
            for (int i = 0; i < entries.length(); i++) {
                String rel = entries.getJSONObject(i).getString("signature_rel_path");
                File sf = dbHelper.resolveSignatureFile(rel);
                if (sf.isFile()) {
                    writeZipEntry(zos, "signatures/" + rel, readAllBytes(new FileInputStream(sf)));
                }
            }
        }

        byte[] zipBytes = baos.toByteArray();
        String savedDisplay = saveZipToDownloads(ctx, filename, zipBytes);
        dbHelper.logAudit(registerId, null, "BACKUP_CREATED",
                "Created backup ZIP: " + filename + " (" + entries.length() + " entries).", "Administrator");
        return savedDisplay;
    }

    public static JSONObject restoreFromUri(Context ctx, InwardDatabaseHelper dbHelper, Uri zipUri, String mode) throws Exception {
        Map<String, byte[]> files = new HashMap<>();
        try (InputStream is = ctx.getContentResolver().openInputStream(zipUri);
             ZipInputStream zis = new ZipInputStream(is)) {
            ZipEntry ze;
            while ((ze = zis.getNextEntry()) != null) {
                if (!ze.isDirectory()) {
                    files.put(ze.getName(), readAllBytes(zis));
                }
            }
        }

        if (!files.containsKey("database.json") || !files.containsKey("manifest.json") || !files.containsKey("integrity.json")) {
            throw new IllegalArgumentException("Invalid backup ZIP: missing required JSON files.");
        }

        JSONObject integrity = new JSONObject(new String(files.get("integrity.json"), StandardCharsets.UTF_8));
        if (!integrity.getString("database_json_sha256").equals(InwardDatabaseHelper.sha256Hex(files.get("database.json")))) {
            throw new IllegalArgumentException("Backup validation failed: database.json SHA-256 mismatch.");
        }

        JSONObject dbData = new JSONObject(new String(files.get("database.json"), StandardCharsets.UTF_8));
        JSONArray registers = dbData.getJSONArray("registers");
        JSONArray entries = dbData.getJSONArray("entries");
        JSONArray comments = dbData.getJSONArray("comments");

        SQLiteDatabase db = dbHelper.getWritableDatabase();
        db.beginTransaction();
        try {
            if ("REPLACE_CURRENT".equals(mode)) {
                String[] trgs = {
                        "trg_prevent_entry_core_update", "trg_prevent_entry_delete",
                        "trg_prevent_comment_update", "trg_prevent_comment_delete",
                        "trg_prevent_audit_update", "trg_prevent_audit_delete"
                };
                for (String t : trgs) db.execSQL("DROP TRIGGER IF EXISTS " + t);
                db.execSQL("DELETE FROM comments");
                db.execSQL("DELETE FROM entries");
                db.execSQL("DELETE FROM registers");
                db.execSQL("DELETE FROM audit_trail");
            } else if ("RESTORE_NEW".equals(mode) && dbHelper.getActiveRegisterId() != null) {
                throw new IllegalStateException("An active register already exists. Close it first or restore as archive.");
            }

            int maxNum = 0;
            try (Cursor c = db.rawQuery("SELECT COALESCE(MAX(register_number), 0) FROM registers", null)) {
                if (c.moveToFirst()) maxNum = c.getInt(0);
            }

            for (int r = 0; r < registers.length(); r++) {
                JSONObject reg = registers.getJSONObject(r);
                String oldRid = reg.getString("register_id");
                String targetRid = "REPLACE_CURRENT".equals(mode)
                        ? oldRid
                        : String.format(Locale.US, "REG-%04d-%s", ++maxNum, UUID.randomUUID().toString().substring(0, 8).toUpperCase(Locale.US));
                int targetNum = "REPLACE_CURRENT".equals(mode) ? reg.getInt("register_number") : maxNum;
                String targetStatus = "REPLACE_CURRENT".equals(mode) ? reg.getString("status")
                        : ("RESTORE_NEW".equals(mode) && r == registers.length() - 1 ? "ACTIVE" : "CLOSED");

                ContentValues rcv = new ContentValues();
                rcv.put("register_id", targetRid);
                rcv.put("register_number", targetNum);
                rcv.put("lab_name", reg.getString("lab_name"));
                rcv.put("faculty_name", reg.getString("faculty_name"));
                rcv.put("room_number", reg.getString("room_number"));
                rcv.put("creation_date", reg.getString("creation_date"));
                rcv.put("creation_time", reg.getString("creation_time"));
                rcv.put("creation_timestamp", reg.getString("creation_timestamp"));
                rcv.put("status", targetStatus);
                rcv.put("closure_date", reg.optString("closure_date", null));
                rcv.put("closure_time", reg.optString("closure_time", null));
                rcv.put("closure_timestamp", reg.optString("closure_timestamp", null));
                rcv.put("closure_summary", reg.optString("closure_summary", null));
                rcv.put("max_entries", reg.optInt("max_entries", 1000));
                db.insertOrThrow("registers", null, rcv);

                Map<Long, Long> entryMap = new HashMap<>();
                for (int i = 0; i < entries.length(); i++) {
                    JSONObject e = entries.getJSONObject(i);
                    if (!oldRid.equals(e.getString("register_id"))) continue;
                    int sno = e.getInt("serial_number");
                    String oldRel = e.getString("signature_rel_path");
                    byte[] sigBytes = files.get("signatures/" + oldRel);
                    String newRel = targetRid + "/sig_" + targetRid + "_" + String.format(Locale.US, "%04d", sno) + ".png";
                    File destSig = dbHelper.resolveSignatureFile(newRel);
                    if (destSig.getParentFile() != null) destSig.getParentFile().mkdirs();
                    if (sigBytes != null) {
                        try (FileOutputStream fos = new FileOutputStream(destSig)) {
                            fos.write(sigBytes);
                        }
                    }
                    String sigSha = sigBytes != null ? InwardDatabaseHelper.sha256Hex(sigBytes) : e.getString("signature_checksum");
                    String hash = InwardDatabaseHelper.computeEntryHash(
                            targetRid, sno, e.getString("entry_date"), e.getString("entry_time"),
                            e.getString("description"), e.getString("person_name"), sigSha);

                    ContentValues ecv = new ContentValues();
                    ecv.put("register_id", targetRid);
                    ecv.put("serial_number", sno);
                    ecv.put("entry_date", e.getString("entry_date"));
                    ecv.put("entry_time", e.getString("entry_time"));
                    ecv.put("entry_timestamp", e.getString("entry_timestamp"));
                    ecv.put("description", e.getString("description"));
                    ecv.put("person_name", e.getString("person_name"));
                    ecv.put("signature_rel_path", newRel);
                    ecv.put("signature_checksum", sigSha);
                    ecv.put("integrity_hash", hash);
                    ecv.put("is_locked", 1);
                    ecv.put("is_struck_off", e.optInt("is_struck_off", 0));
                    ecv.put("strike_off_reason", e.optString("strike_off_reason", null));
                    ecv.put("strike_off_date", e.optString("strike_off_date", null));
                    ecv.put("strike_off_time", e.optString("strike_off_time", null));
                    ecv.put("strike_off_timestamp", e.optString("strike_off_timestamp", null));
                    long newEid = db.insertOrThrow("entries", null, ecv);
                    entryMap.put(e.getLong("entry_id"), newEid);
                }

                for (int j = 0; j < comments.length(); j++) {
                    JSONObject c = comments.getJSONObject(j);
                    if (!oldRid.equals(c.getString("register_id"))) continue;
                    Long newEid = entryMap.get(c.getLong("entry_id"));
                    if (newEid == null) continue;
                    ContentValues ccv = new ContentValues();
                    ccv.put("register_id", targetRid);
                    ccv.put("entry_id", newEid);
                    ccv.put("serial_number", c.getInt("serial_number"));
                    ccv.put("comment_text", c.getString("comment_text"));
                    ccv.put("author", c.optString("author", ""));
                    ccv.put("comment_date", c.getString("comment_date"));
                    ccv.put("comment_time", c.getString("comment_time"));
                    ccv.put("comment_timestamp", c.getString("comment_timestamp"));
                    db.insertOrThrow("comments", null, ccv);
                }
            }

            if ("REPLACE_CURRENT".equals(mode)) {
                dbHelper.createSchemaAndTriggers(db);
            }
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }

        dbHelper.logAudit(dbHelper.getActiveRegisterId(), null, "BACKUP_RESTORED",
                "Restored backup ZIP in mode: " + mode + " (" + entries.length() + " entries).", "Administrator");

        return new JSONObject().put("ok", true).put("entries_restored", entries.length()).put("mode", mode);
    }

    private static JSONArray queryToJsonArray(SQLiteDatabase db, String sql, String[] args) throws Exception {
        JSONArray arr = new JSONArray();
        try (Cursor c = db.rawQuery(sql, args)) {
            while (c.moveToNext()) {
                JSONObject o = new JSONObject();
                for (int i = 0; i < c.getColumnCount(); i++) {
                    String col = c.getColumnName(i);
                    switch (c.getType(i)) {
                        case Cursor.FIELD_TYPE_INTEGER: o.put(col, c.getLong(i)); break;
                        case Cursor.FIELD_TYPE_FLOAT: o.put(col, c.getDouble(i)); break;
                        case Cursor.FIELD_TYPE_STRING: o.put(col, c.getString(i)); break;
                        default: o.put(col, JSONObject.NULL); break;
                    }
                }
                arr.put(o);
            }
        }
        return arr;
    }

    private static void writeZipEntry(ZipOutputStream zos, String name, byte[] data) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(data);
        zos.closeEntry();
    }

    private static byte[] readAllBytes(InputStream is) throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] tmp = new byte[16384];
        int n;
        while ((n = is.read(tmp)) > 0) buf.write(tmp, 0, n);
        return buf.toByteArray();
    }

    private static String saveZipToDownloads(Context ctx, String filename, byte[] data) throws Exception {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ContentValues cv = new ContentValues();
            cv.put(MediaStore.Downloads.DISPLAY_NAME, filename);
            cv.put(MediaStore.Downloads.MIME_TYPE, "application/zip");
            cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/ECE_Lab_Inward_Book");
            Uri uri = ctx.getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
            if (uri == null) throw new Exception("Unable to create ZIP in Downloads.");
            try (OutputStream os = ctx.getContentResolver().openOutputStream(uri)) {
                os.write(data);
            }
            return "Downloads/ECE_Lab_Inward_Book/" + filename;
        } else {
            File dir = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "ECE_Lab_Inward_Book");
            if (!dir.exists()) dir.mkdirs();
            File out = new File(dir, filename);
            try (FileOutputStream fos = new FileOutputStream(out)) {
                fos.write(data);
            }
            return out.getAbsolutePath();
        }
    }
}
