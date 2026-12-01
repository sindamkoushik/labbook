package in.ac.nitw.ece.inwardbook;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.UUID;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Offline SQLite Database Manager for ECE LAB INWARD BOOK - NIT WARANGAL.
 * Enforces permanent entry locking via SQLite triggers, manages comments, strike-offs,
 * 1,000-entry capacity, closure/archiving, SHA-256 tamper detection, PBKDF2 Admin PIN,
 * and immutable audit trail.
 */
public class InwardDatabaseHelper extends SQLiteOpenHelper {

    private static final String DB_NAME = "inward_register.db";
    private static final int DB_VERSION = 1;
    public static final int MAX_ENTRIES_DEFAULT = 1000;

    private final Context appContext;
    private final File signaturesDir;

    public InwardDatabaseHelper(Context context) {
        super(context.getApplicationContext(), DB_NAME, null, DB_VERSION);
        this.appContext = context.getApplicationContext();
        this.signaturesDir = new File(appContext.getFilesDir(), "signatures");
        if (!signaturesDir.exists()) {
            signaturesDir.mkdirs();
        }
    }

    public File getSignaturesDir() {
        if (!signaturesDir.exists()) {
            signaturesDir.mkdirs();
        }
        return signaturesDir;
    }

    public File resolveSignatureFile(String relPath) {
        return new File(getSignaturesDir(), relPath);
    }

    @Override
    public void onConfigure(SQLiteDatabase db) {
        super.onConfigure(db);
        db.setForeignKeyConstraintsEnabled(true);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        createSchemaAndTriggers(db);
        insertDefaultSetting(db, "integrity_enabled", "1");
        insertDefaultSetting(db, "pin_enabled", "0");
        insertDefaultSetting(db, "pin_hash", "");
        insertDefaultSetting(db, "pin_salt", "");
    }

    public void createSchemaAndTriggers(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);");

        db.execSQL("CREATE TABLE IF NOT EXISTS registers (" +
                "register_id TEXT PRIMARY KEY," +
                "register_number INTEGER NOT NULL UNIQUE," +
                "lab_name TEXT NOT NULL," +
                "faculty_name TEXT NOT NULL," +
                "room_number TEXT NOT NULL," +
                "creation_date TEXT NOT NULL," +
                "creation_time TEXT NOT NULL," +
                "creation_timestamp TEXT NOT NULL," +
                "status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'CLOSED'))," +
                "closure_date TEXT," +
                "closure_time TEXT," +
                "closure_timestamp TEXT," +
                "closure_summary TEXT," +
                "max_entries INTEGER NOT NULL DEFAULT 1000" +
                ");");

        db.execSQL("CREATE TABLE IF NOT EXISTS entries (" +
                "entry_id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "register_id TEXT NOT NULL," +
                "serial_number INTEGER NOT NULL," +
                "entry_date TEXT NOT NULL," +
                "entry_time TEXT NOT NULL," +
                "entry_timestamp TEXT NOT NULL," +
                "description TEXT NOT NULL," +
                "person_name TEXT NOT NULL," +
                "signature_rel_path TEXT NOT NULL," +
                "signature_checksum TEXT NOT NULL," +
                "integrity_hash TEXT NOT NULL," +
                "is_locked INTEGER NOT NULL DEFAULT 1 CHECK (is_locked = 1)," +
                "is_struck_off INTEGER NOT NULL DEFAULT 0 CHECK (is_struck_off IN (0, 1))," +
                "strike_off_reason TEXT," +
                "strike_off_date TEXT," +
                "strike_off_time TEXT," +
                "strike_off_timestamp TEXT," +
                "FOREIGN KEY (register_id) REFERENCES registers(register_id) ON DELETE RESTRICT," +
                "UNIQUE (register_id, serial_number)" +
                ");");

        db.execSQL("CREATE INDEX IF NOT EXISTS idx_entries_reg_sno ON entries(register_id, serial_number);");

        db.execSQL("CREATE TABLE IF NOT EXISTS comments (" +
                "comment_id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "register_id TEXT NOT NULL," +
                "entry_id INTEGER NOT NULL," +
                "serial_number INTEGER NOT NULL," +
                "comment_text TEXT NOT NULL," +
                "author TEXT," +
                "comment_date TEXT NOT NULL," +
                "comment_time TEXT NOT NULL," +
                "comment_timestamp TEXT NOT NULL," +
                "FOREIGN KEY (register_id) REFERENCES registers(register_id) ON DELETE RESTRICT," +
                "FOREIGN KEY (entry_id) REFERENCES entries(entry_id) ON DELETE RESTRICT" +
                ");");

        db.execSQL("CREATE TABLE IF NOT EXISTS audit_trail (" +
                "audit_id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "register_id TEXT," +
                "entry_id INTEGER," +
                "event_type TEXT NOT NULL," +
                "event_description TEXT NOT NULL," +
                "event_date TEXT NOT NULL," +
                "event_time TEXT NOT NULL," +
                "event_timestamp TEXT NOT NULL," +
                "author TEXT" +
                ");");

        // Immutability triggers enforcing PERMANENT ENTRY LOCKING
        db.execSQL("CREATE TRIGGER IF NOT EXISTS trg_prevent_entry_core_update " +
                "BEFORE UPDATE ON entries FOR EACH ROW WHEN (" +
                "OLD.register_id != NEW.register_id OR OLD.serial_number != NEW.serial_number OR " +
                "OLD.entry_date != NEW.entry_date OR OLD.entry_time != NEW.entry_time OR " +
                "OLD.entry_timestamp != NEW.entry_timestamp OR OLD.description != NEW.description OR " +
                "OLD.person_name != NEW.person_name OR OLD.signature_rel_path != NEW.signature_rel_path OR " +
                "OLD.signature_checksum != NEW.signature_checksum OR OLD.integrity_hash != NEW.integrity_hash OR " +
                "OLD.is_locked != NEW.is_locked) BEGIN " +
                "SELECT RAISE(ABORT, 'PERMANENT ENTRY LOCK: Original entry cannot be modified.'); END;");

        db.execSQL("CREATE TRIGGER IF NOT EXISTS trg_prevent_entry_delete BEFORE DELETE ON entries " +
                "BEGIN SELECT RAISE(ABORT, 'PERMANENT ENTRY LOCK: Entries cannot be deleted.'); END;");

        db.execSQL("CREATE TRIGGER IF NOT EXISTS trg_prevent_comment_update BEFORE UPDATE ON comments " +
                "BEGIN SELECT RAISE(ABORT, 'PERMANENT LOCK: Comments cannot be modified.'); END;");

        db.execSQL("CREATE TRIGGER IF NOT EXISTS trg_prevent_comment_delete BEFORE DELETE ON comments " +
                "BEGIN SELECT RAISE(ABORT, 'PERMANENT LOCK: Comments cannot be deleted.'); END;");

        db.execSQL("CREATE TRIGGER IF NOT EXISTS trg_prevent_audit_update BEFORE UPDATE ON audit_trail " +
                "BEGIN SELECT RAISE(ABORT, 'AUDIT LOCK: Audit records cannot be modified.'); END;");

        db.execSQL("CREATE TRIGGER IF NOT EXISTS trg_prevent_audit_delete BEFORE DELETE ON audit_trail " +
                "BEGIN SELECT RAISE(ABORT, 'AUDIT LOCK: Audit records cannot be deleted.'); END;");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        createSchemaAndTriggers(db);
    }

    private void insertDefaultSetting(SQLiteDatabase db, String key, String value) {
        ContentValues cv = new ContentValues();
        cv.put("key", key);
        cv.put("value", value);
        db.insertWithOnConflict("app_settings", null, cv, SQLiteDatabase.CONFLICT_IGNORE);
    }

    // -------------------------------------------------------------------------
    // Time & Cryptographic Helpers
    // -------------------------------------------------------------------------
    public static String[] nowParts() {
        Date now = new Date();
        String d = new SimpleDateFormat("dd-MM-yyyy", Locale.US).format(now);
        String t = new SimpleDateFormat("hh:mm a", Locale.US).format(now).toUpperCase(Locale.US);
        String iso = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.US).format(now);
        return new String[]{d, t, iso};
    }

    public static String sha256Hex(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(data);
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format(Locale.US, "%02x", b));
        }
        return sb.toString();
    }

    public static String fileSha256(File f) throws Exception {
        if (f == null || !f.isFile()) return "MISSING_FILE";
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = fis.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
        }
        byte[] digest = md.digest();
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format(Locale.US, "%02x", b));
        }
        return sb.toString();
    }

    public static String computeEntryHash(
            String registerId, int serialNumber, String date, String time,
            String desc, String person, String sigChecksum) throws Exception {
        String payload = registerId + "|" + serialNumber + "|" + date + "|" + time + "|" +
                desc + "|" + person + "|" + (sigChecksum == null ? "" : sigChecksum);
        return sha256Hex(payload.getBytes(StandardCharsets.UTF_8));
    }

    private static String pbkdf2Hex(String pin, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(pin.toCharArray(), salt, 65536, 256);
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] hash = skf.generateSecret(spec).getEncoded();
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) sb.append(String.format(Locale.US, "%02x", b));
        return sb.toString();
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return out;
    }

    // -------------------------------------------------------------------------
    // Settings & Admin PIN
    // -------------------------------------------------------------------------
    public String getSetting(String key, String defVal) {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery("SELECT value FROM app_settings WHERE key = ?", new String[]{key})) {
            return c.moveToFirst() ? c.getString(0) : defVal;
        }
    }

    public void setSetting(String key, String value) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put("key", key);
        cv.put("value", value);
        db.insertWithOnConflict("app_settings", null, cv, SQLiteDatabase.CONFLICT_REPLACE);
    }

    public boolean isPinEnabled() {
        return "1".equals(getSetting("pin_enabled", "0")) && !getSetting("pin_hash", "").isEmpty();
    }

    public boolean isIntegrityEnabled() {
        return "1".equals(getSetting("integrity_enabled", "1"));
    }

    public void setAdminPin(String newPin) throws Exception {
        if (newPin == null || newPin.length() < 4) {
            throw new IllegalArgumentException("PIN must be at least 4 characters.");
        }
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        StringBuilder saltHex = new StringBuilder();
        for (byte b : salt) saltHex.append(String.format(Locale.US, "%02x", b));
        String hashHex = pbkdf2Hex(newPin, salt);
        setSetting("pin_hash", hashHex);
        setSetting("pin_salt", saltHex.toString());
        setSetting("pin_enabled", "1");
        logAudit(getActiveRegisterId(), null, "PIN_CHANGE", "Administrator PIN configured/updated.", "Administrator");
    }

    public void disableAdminPin() {
        setSetting("pin_enabled", "0");
        setSetting("pin_hash", "");
        setSetting("pin_salt", "");
        logAudit(getActiveRegisterId(), null, "PIN_CHANGE", "Administrator PIN disabled.", "Administrator");
    }

    public boolean verifyAdminPin(String pin) {
        if (!isPinEnabled()) return true;
        try {
            String storedHash = getSetting("pin_hash", "");
            String storedSalt = getSetting("pin_salt", "");
            if (pin == null || storedHash.isEmpty() || storedSalt.isEmpty()) return false;
            String candidate = pbkdf2Hex(pin, hexToBytes(storedSalt));
            return MessageDigest.isEqual(
                    candidate.getBytes(StandardCharsets.UTF_8),
                    storedHash.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            return false;
        }
    }

    // -------------------------------------------------------------------------
    // Audit Trail
    // -------------------------------------------------------------------------
    public void logAudit(String registerId, Long entryId, String eventType, String desc, String author) {
        SQLiteDatabase db = getWritableDatabase();
        String[] now = nowParts();
        ContentValues cv = new ContentValues();
        cv.put("register_id", registerId);
        if (entryId != null) cv.put("entry_id", entryId);
        cv.put("event_type", eventType);
        cv.put("event_description", desc);
        cv.put("event_date", now[0]);
        cv.put("event_time", now[1]);
        cv.put("event_timestamp", now[2]);
        cv.put("author", author == null ? "" : author);
        db.insert("audit_trail", null, cv);
    }

    public JSONArray getAuditTrail(String eventTypeFilter) throws Exception {
        SQLiteDatabase db = getReadableDatabase();
        String sql = "SELECT * FROM audit_trail";
        String[] args = null;
        if (eventTypeFilter != null && !eventTypeFilter.isEmpty() && !"ALL".equals(eventTypeFilter)) {
            sql += " WHERE event_type = ?";
            args = new String[]{eventTypeFilter};
        }
        sql += " ORDER BY audit_id DESC LIMIT 500";
        JSONArray arr = new JSONArray();
        try (Cursor c = db.rawQuery(sql, args)) {
            while (c.moveToNext()) {
                JSONObject o = new JSONObject();
                o.put("audit_id", c.getInt(c.getColumnIndexOrThrow("audit_id")));
                o.put("register_id", c.getString(c.getColumnIndexOrThrow("register_id")));
                o.put("event_type", c.getString(c.getColumnIndexOrThrow("event_type")));
                o.put("event_description", c.getString(c.getColumnIndexOrThrow("event_description")));
                o.put("event_date", c.getString(c.getColumnIndexOrThrow("event_date")));
                o.put("event_time", c.getString(c.getColumnIndexOrThrow("event_time")));
                o.put("author", c.getString(c.getColumnIndexOrThrow("author")));
                arr.put(o);
            }
        }
        return arr;
    }

    // -------------------------------------------------------------------------
    // Registers
    // -------------------------------------------------------------------------
    public String getActiveRegisterId() {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery("SELECT register_id FROM registers WHERE status = 'ACTIVE' ORDER BY register_number DESC LIMIT 1", null)) {
            return c.moveToFirst() ? c.getString(0) : null;
        }
    }

    public JSONObject createRegister(String labName, String facultyName, String roomNumber) throws Exception {
        labName = labName == null ? "" : labName.trim();
        facultyName = facultyName == null ? "" : facultyName.trim();
        roomNumber = roomNumber == null ? "" : roomNumber.trim();
        if (labName.isEmpty() || facultyName.isEmpty() || roomNumber.isEmpty()) {
            throw new IllegalArgumentException("Laboratory Name, Faculty Name, and Room Number are mandatory.");
        }
        if (getActiveRegisterId() != null) {
            throw new IllegalStateException("An active register already exists. Close it before creating a new one.");
        }
        SQLiteDatabase db = getWritableDatabase();
        int nextNum = 1;
        try (Cursor c = db.rawQuery("SELECT COALESCE(MAX(register_number), 0) FROM registers", null)) {
            if (c.moveToFirst()) nextNum = c.getInt(0) + 1;
        }
        String regId = String.format(Locale.US, "REG-%04d-%s", nextNum, UUID.randomUUID().toString().substring(0, 8).toUpperCase(Locale.US));
        String[] now = nowParts();
        ContentValues cv = new ContentValues();
        cv.put("register_id", regId);
        cv.put("register_number", nextNum);
        cv.put("lab_name", labName);
        cv.put("faculty_name", facultyName);
        cv.put("room_number", roomNumber);
        cv.put("creation_date", now[0]);
        cv.put("creation_time", now[1]);
        cv.put("creation_timestamp", now[2]);
        cv.put("status", "ACTIVE");
        cv.put("max_entries", MAX_ENTRIES_DEFAULT);
        db.insertOrThrow("registers", null, cv);

        logAudit(regId, null, "REGISTER_CREATED",
                "Created Register #" + nextNum + " (" + labName + ", Room " + roomNumber + ").", facultyName);
        return getRegister(regId);
    }

    public JSONObject updateRegisterConfig(String registerId, String labName, String facultyName, String roomNumber) throws Exception {
        labName = labName.trim();
        facultyName = facultyName.trim();
        roomNumber = roomNumber.trim();
        if (labName.isEmpty() || facultyName.isEmpty() || roomNumber.isEmpty()) {
            throw new IllegalArgumentException("All laboratory fields are mandatory.");
        }
        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put("lab_name", labName);
        cv.put("faculty_name", facultyName);
        cv.put("room_number", roomNumber);
        db.update("registers", cv, "register_id = ? AND status = 'ACTIVE'", new String[]{registerId});
        logAudit(registerId, null, "CONFIGURATION_CHANGE",
                "Updated config to: " + labName + " | " + facultyName + " | " + roomNumber, "Administrator");
        return getRegister(registerId);
    }

    public JSONObject getRegister(String registerId) throws Exception {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery("SELECT * FROM registers WHERE register_id = ?", new String[]{registerId})) {
            if (!c.moveToFirst()) return null;
            return cursorToRegisterJson(db, c);
        }
    }

    public JSONArray listRegisters(String statusFilter) throws Exception {
        SQLiteDatabase db = getReadableDatabase();
        String sql = "SELECT * FROM registers";
        String[] args = null;
        if (statusFilter != null && !statusFilter.isEmpty()) {
            sql += " WHERE status = ?";
            args = new String[]{statusFilter};
        }
        sql += " ORDER BY register_number DESC";
        JSONArray arr = new JSONArray();
        try (Cursor c = db.rawQuery(sql, args)) {
            while (c.moveToNext()) {
                arr.put(cursorToRegisterJson(db, c));
            }
        }
        return arr;
    }

    private JSONObject cursorToRegisterJson(SQLiteDatabase db, Cursor c) throws Exception {
        String rid = c.getString(c.getColumnIndexOrThrow("register_id"));
        int maxE = c.getInt(c.getColumnIndexOrThrow("max_entries"));
        JSONObject o = new JSONObject();
        o.put("register_id", rid);
        o.put("register_number", c.getInt(c.getColumnIndexOrThrow("register_number")));
        o.put("lab_name", c.getString(c.getColumnIndexOrThrow("lab_name")));
        o.put("faculty_name", c.getString(c.getColumnIndexOrThrow("faculty_name")));
        o.put("room_number", c.getString(c.getColumnIndexOrThrow("room_number")));
        o.put("creation_date", c.getString(c.getColumnIndexOrThrow("creation_date")));
        o.put("creation_time", c.getString(c.getColumnIndexOrThrow("creation_time")));
        o.put("status", c.getString(c.getColumnIndexOrThrow("status")));
        o.put("closure_date", c.isNull(c.getColumnIndexOrThrow("closure_date")) ? "" : c.getString(c.getColumnIndexOrThrow("closure_date")));
        o.put("closure_time", c.isNull(c.getColumnIndexOrThrow("closure_time")) ? "" : c.getString(c.getColumnIndexOrThrow("closure_time")));
        o.put("closure_summary", c.isNull(c.getColumnIndexOrThrow("closure_summary")) ? "" : c.getString(c.getColumnIndexOrThrow("closure_summary")));
        o.put("max_entries", maxE);

        int total = 0, active = 0, struck = 0, commentsCount = 0;
        try (Cursor sc = db.rawQuery(
                "SELECT COUNT(*), SUM(CASE WHEN is_struck_off=0 THEN 1 ELSE 0 END), " +
                        "SUM(CASE WHEN is_struck_off=1 THEN 1 ELSE 0 END) FROM entries WHERE register_id = ?",
                new String[]{rid})) {
            if (sc.moveToFirst()) {
                total = sc.getInt(0);
                active = sc.getInt(1);
                struck = sc.getInt(2);
            }
        }
        try (Cursor cc = db.rawQuery("SELECT COUNT(*) FROM comments WHERE register_id = ?", new String[]{rid})) {
            if (cc.moveToFirst()) commentsCount = cc.getInt(0);
        }
        o.put("total_entries", total);
        o.put("active_entries", active);
        o.put("struck_off_entries", struck);
        o.put("remaining_entries", Math.max(0, maxE - total));
        o.put("comments_count", commentsCount);
        o.put("next_serial_number", getNextSerialNumber(rid));
        return o;
    }

    public int getNextSerialNumber(String registerId) {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery("SELECT COALESCE(MAX(serial_number), 0) FROM entries WHERE register_id = ?", new String[]{registerId})) {
            return c.moveToFirst() ? c.getInt(0) + 1 : 1;
        }
    }

    public JSONObject closeRegister(String registerId) throws Exception {
        JSONObject reg = getRegister(registerId);
        if (reg == null) throw new IllegalArgumentException("Register not found.");
        if (!"ACTIVE".equals(reg.getString("status"))) throw new IllegalStateException("Register already closed.");

        String[] now = nowParts();
        String summary = "Closed on " + now[0] + " at " + now[1] +
                ". Total: " + reg.getInt("total_entries") +
                ", Active: " + reg.getInt("active_entries") +
                ", Struck-Off: " + reg.getInt("struck_off_entries") +
                ", Comments: " + reg.getInt("comments_count") + ".";

        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put("status", "CLOSED");
        cv.put("closure_date", now[0]);
        cv.put("closure_time", now[1]);
        cv.put("closure_timestamp", now[2]);
        cv.put("closure_summary", summary);
        db.update("registers", cv, "register_id = ?", new String[]{registerId});

        logAudit(registerId, null, "REGISTER_CLOSED", summary, "Administrator");
        logAudit(registerId, null, "ARCHIVE_CREATED", "Register #" + reg.getInt("register_number") + " archived as read-only.", "Administrator");
        return getRegister(registerId);
    }

    // -------------------------------------------------------------------------
    // Entries, Comments & Strike-Off
    // -------------------------------------------------------------------------
    public JSONObject addEntry(String registerId, String description, String personName, String sigDataUrl) throws Exception {
        description = description == null ? "" : description.trim();
        personName = personName == null ? "" : personName.trim();
        if (description.isEmpty()) throw new IllegalArgumentException("Description is required.");
        if (personName.isEmpty()) throw new IllegalArgumentException("Person Name is required.");
        if (sigDataUrl == null || sigDataUrl.isEmpty()) throw new IllegalArgumentException("Signature is required.");

        JSONObject reg = getRegister(registerId);
        if (reg == null) throw new IllegalArgumentException("Register not found.");
        if (!"ACTIVE".equals(reg.getString("status"))) throw new IllegalStateException("Register is closed.");
        if (reg.getInt("total_entries") >= reg.getInt("max_entries")) {
            throw new IllegalStateException("REGISTER CAPACITY REACHED – " + reg.getInt("max_entries") + " ENTRIES");
        }

        int sno = getNextSerialNumber(registerId);
        String[] now = nowParts();

        String b64 = sigDataUrl.contains(",") ? sigDataUrl.substring(sigDataUrl.indexOf(",") + 1) : sigDataUrl;
        byte[] pngBytes = Base64.decode(b64, Base64.DEFAULT);

        File regSigDir = new File(getSignaturesDir(), registerId);
        if (!regSigDir.exists()) regSigDir.mkdirs();
        String sigName = String.format(Locale.US, "sig_%s_%04d.png", registerId, sno);
        File sigFile = new File(regSigDir, sigName);
        try (FileOutputStream fos = new FileOutputStream(sigFile)) {
            fos.write(pngBytes);
        }

        String sigRel = registerId + "/" + sigName;
        String sigSha = sha256Hex(pngBytes);
        String integrityHash = isIntegrityEnabled()
                ? computeEntryHash(registerId, sno, now[0], now[1], description, personName, sigSha)
                : "";

        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put("register_id", registerId);
        cv.put("serial_number", sno);
        cv.put("entry_date", now[0]);
        cv.put("entry_time", now[1]);
        cv.put("entry_timestamp", now[2]);
        cv.put("description", description);
        cv.put("person_name", personName);
        cv.put("signature_rel_path", sigRel);
        cv.put("signature_checksum", sigSha);
        cv.put("integrity_hash", integrityHash);
        cv.put("is_locked", 1);
        cv.put("is_struck_off", 0);
        long entryId = db.insertOrThrow("entries", null, cv);

        logAudit(registerId, entryId, "ENTRY_CREATED",
                "Saved and locked S.No. " + sno + " from '" + personName + "'.", personName);

        return getEntryById(entryId);
    }

    public JSONObject getEntryById(long entryId) throws Exception {
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor c = db.rawQuery("SELECT * FROM entries WHERE entry_id = ?", new String[]{String.valueOf(entryId)})) {
            if (!c.moveToFirst()) return null;
            return cursorToEntryJson(db, c, true);
        }
    }

    public JSONArray getEntries(String registerId, int offset, int limit, boolean includeSigDataUrl) throws Exception {
        SQLiteDatabase db = getReadableDatabase();
        String sql = "SELECT * FROM entries WHERE register_id = ? ORDER BY serial_number ASC";
        if (limit > 0) sql += " LIMIT " + limit + " OFFSET " + offset;
        JSONArray arr = new JSONArray();
        try (Cursor c = db.rawQuery(sql, new String[]{registerId})) {
            while (c.moveToNext()) {
                arr.put(cursorToEntryJson(db, c, includeSigDataUrl));
            }
        }
        return arr;
    }

    private JSONObject cursorToEntryJson(SQLiteDatabase db, Cursor c, boolean includeSigDataUrl) throws Exception {
        long entryId = c.getLong(c.getColumnIndexOrThrow("entry_id"));
        String sigRel = c.getString(c.getColumnIndexOrThrow("signature_rel_path"));
        JSONObject o = new JSONObject();
        o.put("entry_id", entryId);
        o.put("register_id", c.getString(c.getColumnIndexOrThrow("register_id")));
        o.put("serial_number", c.getInt(c.getColumnIndexOrThrow("serial_number")));
        o.put("entry_date", c.getString(c.getColumnIndexOrThrow("entry_date")));
        o.put("entry_time", c.getString(c.getColumnIndexOrThrow("entry_time")));
        o.put("entry_timestamp", c.getString(c.getColumnIndexOrThrow("entry_timestamp")));
        o.put("description", c.getString(c.getColumnIndexOrThrow("description")));
        o.put("person_name", c.getString(c.getColumnIndexOrThrow("person_name")));
        o.put("signature_rel_path", sigRel);
        o.put("signature_checksum", c.getString(c.getColumnIndexOrThrow("signature_checksum")));
        o.put("integrity_hash", c.getString(c.getColumnIndexOrThrow("integrity_hash")));
        o.put("is_struck_off", c.getInt(c.getColumnIndexOrThrow("is_struck_off")) == 1);
        o.put("strike_off_reason", c.isNull(c.getColumnIndexOrThrow("strike_off_reason")) ? "" : c.getString(c.getColumnIndexOrThrow("strike_off_reason")));
        o.put("strike_off_date", c.isNull(c.getColumnIndexOrThrow("strike_off_date")) ? "" : c.getString(c.getColumnIndexOrThrow("strike_off_date")));
        o.put("strike_off_time", c.isNull(c.getColumnIndexOrThrow("strike_off_time")) ? "" : c.getString(c.getColumnIndexOrThrow("strike_off_time")));

        if (includeSigDataUrl) {
            File sf = resolveSignatureFile(sigRel);
            if (sf.isFile()) {
                byte[] bytes = new byte[(int) sf.length()];
                try (FileInputStream fis = new FileInputStream(sf)) {
                    fis.read(bytes);
                }
                o.put("signature_data_url", "data:image/png;base64," + Base64.encodeToString(bytes, Base64.NO_WRAP));
            } else {
                o.put("signature_data_url", "");
            }
        }

        JSONArray comments = new JSONArray();
        try (Cursor cc = db.rawQuery("SELECT * FROM comments WHERE entry_id = ? ORDER BY comment_id ASC", new String[]{String.valueOf(entryId)})) {
            while (cc.moveToNext()) {
                JSONObject co = new JSONObject();
                co.put("comment_id", cc.getInt(cc.getColumnIndexOrThrow("comment_id")));
                co.put("comment_text", cc.getString(cc.getColumnIndexOrThrow("comment_text")));
                co.put("author", cc.isNull(cc.getColumnIndexOrThrow("author")) ? "" : cc.getString(cc.getColumnIndexOrThrow("author")));
                co.put("comment_date", cc.getString(cc.getColumnIndexOrThrow("comment_date")));
                co.put("comment_time", cc.getString(cc.getColumnIndexOrThrow("comment_time")));
                comments.put(co);
            }
        }
        o.put("comments", comments);
        return o;
    }

    public void addComment(long entryId, String text, String author) throws Exception {
        text = text == null ? "" : text.trim();
        author = author == null ? "" : author.trim();
        if (text.isEmpty()) throw new IllegalArgumentException("Comment text is required.");
        JSONObject entry = getEntryById(entryId);
        if (entry == null) throw new IllegalArgumentException("Entry not found.");
        JSONObject reg = getRegister(entry.getString("register_id"));
        if (!"ACTIVE".equals(reg.getString("status"))) throw new IllegalStateException("Register is closed.");

        String[] now = nowParts();
        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put("register_id", entry.getString("register_id"));
        cv.put("entry_id", entryId);
        cv.put("serial_number", entry.getInt("serial_number"));
        cv.put("comment_text", text);
        cv.put("author", author);
        cv.put("comment_date", now[0]);
        cv.put("comment_time", now[1]);
        cv.put("comment_timestamp", now[2]);
        db.insertOrThrow("comments", null, cv);

        logAudit(entry.getString("register_id"), entryId, "COMMENT_ADDED",
                "Comment added to S.No. " + entry.getInt("serial_number") + ": " + text, author);
    }

    public void strikeOffEntry(long entryId, String reason, String author) throws Exception {
        reason = reason == null ? "" : reason.trim();
        author = author == null ? "" : author.trim();
        if (reason.isEmpty()) throw new IllegalArgumentException("Strike-off reason is mandatory.");
        JSONObject entry = getEntryById(entryId);
        if (entry == null) throw new IllegalArgumentException("Entry not found.");
        if (entry.getBoolean("is_struck_off")) throw new IllegalStateException("Entry is already struck off.");
        JSONObject reg = getRegister(entry.getString("register_id"));
        if (!"ACTIVE".equals(reg.getString("status"))) throw new IllegalStateException("Register is closed.");

        String[] now = nowParts();
        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put("is_struck_off", 1);
        cv.put("strike_off_reason", reason);
        cv.put("strike_off_date", now[0]);
        cv.put("strike_off_time", now[1]);
        cv.put("strike_off_timestamp", now[2]);
        db.update("entries", cv, "entry_id = ?", new String[]{String.valueOf(entryId)});

        logAudit(entry.getString("register_id"), entryId, "ENTRY_STRUCK_OFF",
                "Struck off S.No. " + entry.getInt("serial_number") + ". Reason: " + reason, author);
    }

    public JSONArray searchEntries(String registerId, JSONObject filters) throws Exception {
        JSONArray all = getEntries(registerId, 0, 0, true);
        String sno = filters.optString("serial_number", "").trim();
        String desc = filters.optString("description", "").trim().toLowerCase(Locale.US);
        String person = filters.optString("person_name", "").trim().toLowerCase(Locale.US);
        String date = filters.optString("date", "").trim();
        String month = filters.optString("month", "").trim();
        String year = filters.optString("year", "").trim();
        String comment = filters.optString("comment", "").trim().toLowerCase(Locale.US);
        String status = filters.optString("status_filter", "ALL");

        JSONArray out = new JSONArray();
        for (int i = 0; i < all.length(); i++) {
            JSONObject e = all.getJSONObject(i);
            if (!sno.isEmpty() && !String.valueOf(e.getInt("serial_number")).equals(sno)) continue;
            if (!desc.isEmpty() && !e.getString("description").toLowerCase(Locale.US).contains(desc)) continue;
            if (!person.isEmpty() && !e.getString("person_name").toLowerCase(Locale.US).contains(person)) continue;
            String ed = e.getString("entry_date");
            if (!date.isEmpty() && !ed.contains(date)) continue;
            if (!month.isEmpty() && ed.length() >= 5 && !ed.substring(3, 5).equals(month.length() == 1 ? "0" + month : month)) continue;
            if (!year.isEmpty() && ed.length() >= 10 && !ed.substring(6, 10).equals(year)) continue;
            boolean struck = e.getBoolean("is_struck_off");
            if ("ACTIVE".equals(status) && struck) continue;
            if ("STRUCK_OFF".equals(status) && !struck) continue;
            JSONArray cmts = e.getJSONArray("comments");
            if ("WITH_COMMENTS".equals(status) && cmts.length() == 0) continue;
            if (!comment.isEmpty()) {
                boolean matchedCmt = false;
                for (int j = 0; j < cmts.length(); j++) {
                    if (cmts.getJSONObject(j).getString("comment_text").toLowerCase(Locale.US).contains(comment)) {
                        matchedCmt = true;
                        break;
                    }
                }
                if (!matchedCmt) continue;
            }
            out.put(e);
        }
        return out;
    }

    public JSONObject verifyRegisterIntegrity(String registerId) throws Exception {
        JSONArray entries = getEntries(registerId, 0, 0, false);
        JSONArray mismatches = new JSONArray();
        for (int i = 0; i < entries.length(); i++) {
            JSONObject e = entries.getJSONObject(i);
            int sno = e.getInt("serial_number");
            File sf = resolveSignatureFile(e.getString("signature_rel_path"));
            String actualSigSha = fileSha256(sf);
            if ("MISSING_FILE".equals(actualSigSha)) {
                mismatches.put(new JSONObject().put("serial_number", sno).put("reason", "Signature file missing."));
                continue;
            }
            String storedSigSha = e.getString("signature_checksum");
            if (!storedSigSha.isEmpty() && !storedSigSha.equals(actualSigSha)) {
                mismatches.put(new JSONObject().put("serial_number", sno).put("reason", "Signature checksum mismatch."));
                continue;
            }
            String storedHash = e.getString("integrity_hash");
            if (!storedHash.isEmpty()) {
                String recomputed = computeEntryHash(
                        e.getString("register_id"), sno, e.getString("entry_date"),
                        e.getString("entry_time"), e.getString("description"),
                        e.getString("person_name"), actualSigSha);
                if (!recomputed.equals(storedHash)) {
                    mismatches.put(new JSONObject().put("serial_number", sno).put("reason", "SHA-256 entry hash mismatch."));
                }
            }
        }
        boolean verified = mismatches.length() == 0;
        logAudit(registerId, null, "INTEGRITY_VERIFICATION",
                (verified ? "REGISTER INTEGRITY VERIFIED" : "INTEGRITY WARNING (" + mismatches.length() + " mismatch)") +
                        " across " + entries.length() + " entries.", "Administrator");
        JSONObject res = new JSONObject();
        res.put("verified", verified);
        res.put("checked_entries", entries.length());
        res.put("mismatches", mismatches);
        res.put("notice", "SHA-256 integrity verification is a local tamper-detection mechanism, not a legally certified digital signature.");
        return res;
    }
}
