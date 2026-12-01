# Keep JavascriptInterface bridge methods
-keepclassmembers class in.ac.nitw.ece.inwardbook.MainActivity$AndroidBridge {
    @android.webkit.JavascriptInterface <methods>;
}
