package in.ac.nitw.ece.inwardbook;

import android.content.ContentValues;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Rect;
import android.graphics.Typeface;
import android.graphics.pdf.PdfDocument;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.text.Layout;
import android.text.StaticLayout;
import android.text.TextPaint;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;

/**
 * Native Offline A4 Ruled-Register PDF Exporter using Android's built-in PdfDocument.
 * Saves PDF directly into the device's Downloads folder.
 */
public class PdfExporter {

    private static final int PAGE_W = 595; // A4 width in points (72 dpi)
    private static final int PAGE_H = 842; // A4 height in points
    private static final int MARGIN = 36;

    public static String exportToDownloads(
            Context ctx, InwardDatabaseHelper db, String registerId, JSONArray entries, String subtitleNote) throws Exception {
        JSONObject reg = db.getRegister(registerId);
        if (reg == null) throw new IllegalArgumentException("Register not found.");
        if (entries == null) entries = db.getEntries(registerId, 0, 0, false);

        String[] now = InwardDatabaseHelper.nowParts();
        PdfDocument pdf = new PdfDocument();

        // 1. COVER PAGE
        PdfDocument.Page coverPage = pdf.startPage(new PdfDocument.PageInfo.Builder(PAGE_W, PAGE_H, 1).create());
        drawCoverPage(coverPage.getCanvas(), reg, entries.length(), subtitleNote, now);
        pdf.finishPage(coverPage);

        // 2. RULED REGISTER PAGES
        int pageNum = 2;
        PdfDocument.Page currentPage = pdf.startPage(new PdfDocument.PageInfo.Builder(PAGE_W, PAGE_H, pageNum).create());
        Canvas canvas = currentPage.getCanvas();
        int y = drawRegisterChrome(canvas, reg, pageNum - 1, now);

        TextPaint bodyPaint = new TextPaint(Paint.ANTI_ALIAS_FLAG);
        bodyPaint.setColor(Color.parseColor("#1F2933"));
        bodyPaint.setTextSize(8.5f);

        TextPaint strikePaint = new TextPaint(bodyPaint);
        strikePaint.setColor(Color.parseColor("#616E7C"));
        strikePaint.setStrikeThruText(true);

        TextPaint boldPaint = new TextPaint(bodyPaint);
        boldPaint.setTypeface(Typeface.DEFAULT_BOLD);

        TextPaint redPaint = new TextPaint(bodyPaint);
        redPaint.setColor(Color.parseColor("#B91C1C"));
        redPaint.setTypeface(Typeface.DEFAULT_BOLD);
        redPaint.setTextSize(8f);

        TextPaint commentPaint = new TextPaint(bodyPaint);
        commentPaint.setColor(Color.parseColor("#243B53"));
        commentPaint.setTextSize(7.8f);

        Paint borderPaint = new Paint();
        borderPaint.setColor(Color.parseColor("#9FB3C8"));
        borderPaint.setStrokeWidth(0.7f);
        borderPaint.setStyle(Paint.Style.STROKE);

        Paint bgPaint = new Paint();

        int[] colX = {MARGIN, MARGIN + 34, MARGIN + 96, MARGIN + 300, MARGIN + 415, PAGE_W - MARGIN};

        for (int i = 0; i < entries.length(); i++) {
            JSONObject e = entries.getJSONObject(i);
            boolean struck = e.getBoolean("is_struck_off");
            TextPaint pUse = struck ? strikePaint : bodyPaint;

            StaticLayout descLayout = StaticLayout.Builder.obtain(
                    e.getString("description"), 0, e.getString("description").length(), pUse, colX[3] - colX[2] - 8).build();
            StaticLayout personLayout = StaticLayout.Builder.obtain(
                    e.getString("person_name"), 0, e.getString("person_name").length(), pUse, colX[4] - colX[3] - 8).build();

            int rowH = Math.max(42, Math.max(descLayout.getHeight(), personLayout.getHeight()) + 12);

            String strikeLine = struck
                    ? "STRUCK OFF — Reason: " + e.getString("strike_off_reason") + " | Date: " +
                    e.getString("strike_off_date") + " | Time: " + e.getString("strike_off_time")
                    : "";
            StaticLayout strikeLayout = struck
                    ? StaticLayout.Builder.obtain(strikeLine, 0, strikeLine.length(), redPaint, PAGE_W - 2 * MARGIN - 10).build()
                    : null;

            JSONArray cmts = e.getJSONArray("comments");
            StringBuilder cmtSb = new StringBuilder();
            if (cmts.length() > 0) {
                cmtSb.append("COMMENTS / REMARKS:\n");
                for (int j = 0; j < cmts.length(); j++) {
                    JSONObject c = cmts.getJSONObject(j);
                    String auth = c.getString("author").isEmpty() ? "" : " (" + c.getString("author") + ")";
                    cmtSb.append("• [").append(c.getString("comment_date")).append(" ")
                            .append(c.getString("comment_time")).append("]").append(auth)
                            .append(": ").append(c.getString("comment_text")).append("\n");
                }
            }
            StaticLayout cmtLayout = cmtSb.length() > 0
                    ? StaticLayout.Builder.obtain(cmtSb.toString().trim(), 0, cmtSb.toString().trim().length(),
                    commentPaint, PAGE_W - 2 * MARGIN - 10).build()
                    : null;

            int extraH = (strikeLayout != null ? strikeLayout.getHeight() + 8 : 0)
                    + (cmtLayout != null ? cmtLayout.getHeight() + 10 : 0);

            if (y + rowH + extraH > PAGE_H - 46) {
                pdf.finishPage(currentPage);
                pageNum++;
                currentPage = pdf.startPage(new PdfDocument.PageInfo.Builder(PAGE_W, PAGE_H, pageNum).create());
                canvas = currentPage.getCanvas();
                y = drawRegisterChrome(canvas, reg, pageNum - 1, now);
            }

            if (struck) {
                bgPaint.setColor(Color.parseColor("#FEF2F2"));
                canvas.drawRect(MARGIN, y, PAGE_W - MARGIN, y + rowH, bgPaint);
            }

            canvas.drawText(String.valueOf(e.getInt("serial_number")), colX[0] + 8, y + 14, boldPaint);
            canvas.drawText(e.getString("entry_date"), colX[1] + 4, y + 13, pUse);
            canvas.drawText(e.getString("entry_time"), colX[1] + 4, y + 25, pUse);

            canvas.save();
            canvas.translate(colX[2] + 4, y + 5);
            descLayout.draw(canvas);
            canvas.restore();

            canvas.save();
            canvas.translate(colX[3] + 4, y + 5);
            personLayout.draw(canvas);
            canvas.restore();

            File sigFile = db.resolveSignatureFile(e.getString("signature_rel_path"));
            if (sigFile.isFile()) {
                Bitmap bmp = BitmapFactory.decodeFile(sigFile.getAbsolutePath());
                if (bmp != null) {
                    Rect dst = new Rect(colX[4] + 4, y + 4, colX[5] - 4, y + Math.min(rowH - 4, 38));
                    canvas.drawBitmap(bmp, null, dst, null);
                    bmp.recycle();
                }
            }

            canvas.drawRect(MARGIN, y, PAGE_W - MARGIN, y + rowH, borderPaint);
            for (int cIdx = 1; cIdx < colX.length - 1; cIdx++) {
                canvas.drawLine(colX[cIdx], y, colX[cIdx], y + rowH, borderPaint);
            }
            y += rowH;

            if (strikeLayout != null) {
                int sh = strikeLayout.getHeight() + 8;
                bgPaint.setColor(Color.parseColor("#FEE2E2"));
                canvas.drawRect(MARGIN, y, PAGE_W - MARGIN, y + sh, bgPaint);
                canvas.save();
                canvas.translate(MARGIN + 5, y + 4);
                strikeLayout.draw(canvas);
                canvas.restore();
                canvas.drawRect(MARGIN, y, PAGE_W - MARGIN, y + sh, borderPaint);
                y += sh;
            }

            if (cmtLayout != null) {
                int ch = cmtLayout.getHeight() + 10;
                bgPaint.setColor(Color.parseColor("#F8FAFC"));
                canvas.drawRect(MARGIN, y, PAGE_W - MARGIN, y + ch, bgPaint);
                canvas.save();
                canvas.translate(MARGIN + 5, y + 5);
                cmtLayout.draw(canvas);
                canvas.restore();
                canvas.drawRect(MARGIN, y, PAGE_W - MARGIN, y + ch, borderPaint);
                y += ch;
            }
        }

        pdf.finishPage(currentPage);

        String filename = "ECE_Inward_Register_" + reg.getInt("register_number") + "_" +
                now[0].replace("-", "") + ".pdf";
        String savedDisplay = saveBytesToDownloads(ctx, filename, "application/pdf", pdf);
        pdf.close();

        db.logAudit(registerId, null, "PDF_EXPORTED", "Exported PDF: " + filename + " (" + entries.length() + " entries).", "User");
        return savedDisplay;
    }

    private static void drawCoverPage(Canvas c, JSONObject reg, int exportedCount, String subtitle, String[] now) throws Exception {
        Paint navy = new Paint(Paint.ANTI_ALIAS_FLAG);
        navy.setColor(Color.parseColor("#102A43"));
        Paint border = new Paint();
        border.setColor(Color.parseColor("#102A43"));
        border.setStyle(Paint.Style.STROKE);
        border.setStrokeWidth(2f);
        c.drawRect(28, 28, PAGE_W - 28, PAGE_H - 28, border);
        c.drawRect(34, 34, PAGE_W - 34, 118, navy);

        Paint titleW = new Paint(Paint.ANTI_ALIAS_FLAG);
        titleW.setColor(Color.WHITE);
        titleW.setTextAlign(Paint.Align.CENTER);
        titleW.setTypeface(Typeface.DEFAULT_BOLD);
        titleW.setTextSize(15f);
        c.drawText("NATIONAL INSTITUTE OF TECHNOLOGY WARANGAL", PAGE_W / 2f, 68, titleW);
        titleW.setTextSize(10f);
        c.drawText("DEPARTMENT OF ELECTRONICS AND COMMUNICATION ENGINEERING", PAGE_W / 2f, 92, titleW);

        Paint big = new Paint(Paint.ANTI_ALIAS_FLAG);
        big.setColor(Color.parseColor("#102A43"));
        big.setTextAlign(Paint.Align.CENTER);
        big.setTypeface(Typeface.DEFAULT_BOLD);
        big.setTextSize(24f);
        c.drawText("LAB INWARD BOOK", PAGE_W / 2f, 195, big);

        Paint sub = new Paint(Paint.ANTI_ALIAS_FLAG);
        sub.setColor(Color.parseColor("#52606D"));
        sub.setTextAlign(Paint.Align.CENTER);
        sub.setTextSize(11f);
        c.drawText(subtitle != null && !subtitle.isEmpty() ? subtitle : "Official Offline Laboratory Inward Register", PAGE_W / 2f, 220, sub);

        String[][] rows = {
                {"Laboratory Name", reg.getString("lab_name")},
                {"Faculty / Lab Incharge", reg.getString("faculty_name")},
                {"Room Number", reg.getString("room_number")},
                {"Register Number", "#" + reg.getInt("register_number") + " (" + reg.getString("register_id") + ")"},
                {"Register Status", reg.getString("status")},
                {"Creation Date", reg.getString("creation_date") + " (" + reg.getString("creation_time") + ")"},
                {"Closure Date", reg.getString("closure_date").isEmpty() ? "Active / Open" : reg.getString("closure_date") + " (" + reg.getString("closure_time") + ")"},
                {"Total Entries", reg.getInt("total_entries") + " / " + reg.getInt("max_entries")},
                {"Active / Struck-Off", reg.getInt("active_entries") + " Active | " + reg.getInt("struck_off_entries") + " Struck-Off"},
                {"Exported Entries", String.valueOf(exportedCount)},
                {"PDF Generated On", now[0] + " at " + now[1]}
        };

        int y = 265;
        Paint cellBg = new Paint();
        cellBg.setColor(Color.parseColor("#EBF2F8"));
        Paint grid = new Paint();
        grid.setColor(Color.parseColor("#9FB3C8"));
        grid.setStyle(Paint.Style.STROKE);
        Paint kPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        kPaint.setColor(Color.parseColor("#102A43"));
        kPaint.setTypeface(Typeface.DEFAULT_BOLD);
        kPaint.setTextSize(10f);
        Paint vPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        vPaint.setColor(Color.parseColor("#1F2933"));
        vPaint.setTextSize(10f);

        for (String[] r : rows) {
            c.drawRect(60, y, 235, y + 28, cellBg);
            c.drawRect(60, y, PAGE_W - 60, y + 28, grid);
            c.drawLine(235, y, 235, y + 28, grid);
            c.drawText(r[0], 70, y + 18, kPaint);
            c.drawText(r[1], 245, y + 18, vPaint);
            y += 28;
        }
    }

    private static int drawRegisterChrome(Canvas c, JSONObject reg, int regPageNum, String[] now) throws Exception {
        Paint rule = new Paint();
        rule.setColor(Color.parseColor("#EDF4FB"));
        for (int ry = 105; ry < PAGE_H - 42; ry += 20) {
            c.drawLine(MARGIN, ry, PAGE_W - MARGIN, ry, rule);
        }

        Paint h1 = new Paint(Paint.ANTI_ALIAS_FLAG);
        h1.setColor(Color.parseColor("#102A43"));
        h1.setTypeface(Typeface.DEFAULT_BOLD);
        h1.setTextAlign(Paint.Align.CENTER);
        h1.setTextSize(10.5f);
        c.drawText("NATIONAL INSTITUTE OF TECHNOLOGY WARANGAL", PAGE_W / 2f, 34, h1);
        h1.setTextSize(8.5f);
        c.drawText("DEPARTMENT OF ELECTRONICS AND COMMUNICATION ENGINEERING", PAGE_W / 2f, 48, h1);
        h1.setTextSize(9f);
        c.drawText("LAB INWARD BOOK  |  " + reg.getString("lab_name") + " (Room: " + reg.getString("room_number") + ")", PAGE_W / 2f, 62, h1);

        Paint navy = new Paint();
        navy.setColor(Color.parseColor("#102A43"));
        c.drawRect(MARGIN, 72, PAGE_W - MARGIN, 92, navy);

        Paint th = new Paint(Paint.ANTI_ALIAS_FLAG);
        th.setColor(Color.WHITE);
        th.setTypeface(Typeface.DEFAULT_BOLD);
        th.setTextSize(8.5f);
        c.drawText("S.No.", MARGIN + 6, 85, th);
        c.drawText("Date & Time", MARGIN + 40, 85, th);
        c.drawText("Description of Material / Item", MARGIN + 102, 85, th);
        c.drawText("Person Name", MARGIN + 306, 85, th);
        c.drawText("Signature", MARGIN + 425, 85, th);

        // Footer
        Paint foot = new Paint(Paint.ANTI_ALIAS_FLAG);
        foot.setColor(Color.parseColor("#52606D"));
        foot.setTextSize(8f);
        c.drawText("Register #" + reg.getInt("register_number"), MARGIN, PAGE_H - 20, foot);
        foot.setTextAlign(Paint.Align.CENTER);
        c.drawText("Page " + regPageNum, PAGE_W / 2f, PAGE_H - 20, foot);
        foot.setTextAlign(Paint.Align.RIGHT);
        c.drawText("Generated: " + now[0] + " " + now[1], PAGE_W - MARGIN, PAGE_H - 20, foot);

        return 94;
    }

    private static String saveBytesToDownloads(Context ctx, String filename, String mime, PdfDocument pdf) throws Exception {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ContentValues cv = new ContentValues();
            cv.put(MediaStore.Downloads.DISPLAY_NAME, filename);
            cv.put(MediaStore.Downloads.MIME_TYPE, mime);
            cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/ECE_Lab_Inward_Book");
            Uri uri = ctx.getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
            if (uri == null) throw new Exception("Unable to create file in Downloads.");
            try (OutputStream os = ctx.getContentResolver().openOutputStream(uri)) {
                pdf.writeTo(os);
            }
            return "Downloads/ECE_Lab_Inward_Book/" + filename;
        } else {
            File dir = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "ECE_Lab_Inward_Book");
            if (!dir.exists()) dir.mkdirs();
            File out = new File(dir, filename);
            try (FileOutputStream fos = new FileOutputStream(out)) {
                pdf.writeTo(fos);
            }
            return out.getAbsolutePath();
        }
    }
}
