# ECE LAB INWARD BOOK – NIT WARANGAL (Android APK — GitHub Actions Ready)

Offline Android Digital Laboratory Inward Register for the Department of Electronics and Communication Engineering, National Institute of Technology Warangal.

## How to Build the APK on GitHub (Zero Local Setup Required)

1. Create a new repository on [GitHub](https://github.com/new) (Public or Private).
2. Extract this ZIP archive and upload all files (including the hidden `.github/workflows/build_apk.yml` folder!) to the root of your repository, or push via Git:
   ```bash
   git init
   git add .
   git commit -m "Initial commit: ECE Lab Inward Book Android"
   git branch -M main
   git remote add origin https://github.com/<YOUR_USERNAME>/<YOUR_REPO>.git
   git push -u origin main
   ```
3. Open the **Actions** tab in your GitHub repository.
4. Click the workflow run **Build ECE Lab Inward Book Android APK** (or click **Run workflow** manually).
5. Wait ~1–2 minutes for Gradle to finish, then scroll down to **Artifacts** and download **`ECE_Lab_Inward_Book_NIT_Warangal_APK`** containing **`ECE_Lab_Inward_Book_NIT_Warangal.apk`**.
6. Transfer the APK to your Android phone/tablet (Android 8.0 / API 26+) and install it.

## Offline Architecture
- **No Internet Permission**: `AndroidManifest.xml` intentionally omits `INTERNET` permission.
- **Native Android SQLite (`InwardDatabaseHelper.java`)**: Permanent entry locking enforced by SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers, PBKDF2-HMAC-SHA256 Admin PIN, SHA-256 tamper detection, 1,000-entry capacity, closure/archiving, and immutable audit trail.
- **Native A4 Ruled PDF (`PdfExporter.java`)**: Exports cover page + ruled register pages with signatures, comments, and strike-offs directly into `Downloads/ECE_Lab_Inward_Book/`.
- **Native Portable ZIP Backup & Restore (`BackupManager.java`)**: Exports and validates `ECE_LAB_BACKUP_*.zip` with all 3 restore modes.
