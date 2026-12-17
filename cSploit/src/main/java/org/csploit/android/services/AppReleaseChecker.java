package org.csploit.android.services;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

import androidx.core.content.FileProvider;

import org.csploit.android.BuildConfig;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/** Diálogo al abrir si hay APK nueva en Dujani/cSploit-Next.
 *  Solo descarga/instala si el usuario pulsa Descargar. */
public final class AppReleaseChecker {
    private static boolean checked;
    private AppReleaseChecker() {}

    public static synchronized void check(Activity activity) {
        if (checked || activity == null) return;
        checked = true;
        new Thread(() -> {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(
                    "https://api.github.com/repos/Dujani/cSploit-Next/releases/latest").openConnection();
                c.setConnectTimeout(10000); c.setReadTimeout(15000);
                c.setRequestProperty("Accept", "application/vnd.github+json");
                if (c.getResponseCode() != 200) return;
                StringBuilder sb = new StringBuilder();
                try (BufferedReader r = new BufferedReader(new InputStreamReader(
                        c.getInputStream(), StandardCharsets.UTF_8))) {
                    String line; while ((line = r.readLine()) != null) sb.append(line);
                }
                JSONObject rel = new JSONObject(sb.toString());
                String tag = rel.optString("tag_name", "").replaceFirst("^v", "");
                if (!isNewer(tag, BuildConfig.VERSION_NAME)) return;
                JSONArray assets = rel.optJSONArray("assets");
                String url = null; long size = 0;
                if (assets != null) for (int i = 0; i < assets.length(); i++) {
                    JSONObject a = assets.getJSONObject(i);
                    if (a.optString("name", "").endsWith(".apk")) {
                        url = a.optString("browser_download_url", "");
                        size = a.optLong("size", 0); break;
                    }
                }
                if (url == null || !url.startsWith("https://github.com/Dujani/cSploit-Next/")) return;
                final String downloadUrl = url; final long total = size;
                activity.runOnUiThread(() -> {
                    if (activity.isFinishing()) return;
                    new AlertDialog.Builder(activity)
                        .setTitle("Nueva versión de cSploit")
                        .setMessage("Hay una versión nueva en el repositorio: " + tag
                            + "\nInstalada: " + BuildConfig.VERSION_NAME
                            + "\n¿Descargarla e instalarla ahora?")
                        .setPositiveButton("Descargar", (d, w) ->
                            download(activity, downloadUrl, total, tag))
                        .setNegativeButton("Ahora no", null)
                        .show();
                });
            } catch (Exception ignored) { }
        }, "AppReleaseChecker").start();
    }

    static boolean isNewer(String remote, String local) {
        int[] r = parts(remote), l = parts(local);
        for (int i = 0; i < Math.max(r.length, l.length); i++) {
            int rv = i < r.length ? r[i] : 0, lv = i < l.length ? l[i] : 0;
            if (rv != lv) return rv > lv;
        }
        return false;
    }
    private static int[] parts(String v) {
        String clean = v == null ? "" : v.split("[-+]")[0];
        String[] s = clean.split("\\."); int[] out = new int[s.length];
        for (int i = 0; i < s.length; i++)
            try { out[i] = Integer.parseInt(s[i].replaceAll("[^0-9]", "")); }
            catch (Exception e) { out[i] = 0; }
        return out;
    }

    private static void download(Activity activity, String url, long total, String tag) {
        ProgressBar bar = new ProgressBar(activity, null,
            android.R.attr.progressBarStyleHorizontal);
        bar.setMax(100);
        TextView label = new TextView(activity); label.setText("Descargando… 0 %");
        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(LinearLayout.VERTICAL); box.setPadding(48, 32, 48, 16);
        box.addView(label); box.addView(bar);
        AlertDialog dialog = new AlertDialog.Builder(activity)
            .setTitle("Descargando cSploit " + tag).setView(box)
            .setCancelable(false).create();
        dialog.show();
        new Thread(() -> {
            try {
                File out = new File(activity.getCacheDir(), "csploit-" + tag + ".apk");
                HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
                c.setConnectTimeout(15000); c.setReadTimeout(30000);
                long expected = total > 0 ? total : c.getContentLengthLong();
                long done = 0; byte[] buf = new byte[65536]; int n;
                try (InputStream in = c.getInputStream();
                     FileOutputStream fos = new FileOutputStream(out)) {
                    while ((n = in.read(buf)) > 0) {
                        fos.write(buf, 0, n); done += n;
                        int pct = expected > 0 ? (int) Math.min(100, done * 100 / expected) : 0;
                        activity.runOnUiThread(() -> {
                            bar.setProgress(pct);
                            label.setText("Descargando… " + pct + " %");
                        });
                    }
                }
                activity.runOnUiThread(() -> {
                    bar.setProgress(100); label.setText("Descargando… 100 %");
                    dialog.dismiss();
                    Uri uri = FileProvider.getUriForFile(activity,
                        BuildConfig.APPLICATION_ID + ".fileprovider", out);
                    Intent intent = new Intent(Intent.ACTION_VIEW)
                        .setDataAndType(uri, "application/vnd.android.package-archive")
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                            | Intent.FLAG_ACTIVITY_NEW_TASK);
                    activity.startActivity(intent);
                });
            } catch (Exception e) {
                activity.runOnUiThread(() -> {
                    dialog.dismiss();
                    new AlertDialog.Builder(activity).setTitle("Error")
                        .setMessage("No se pudo descargar la actualización: " + e.getMessage())
                        .setPositiveButton("Aceptar", null).show();
                });
            }
        }, "AppReleaseDownload").start();
    }
}
