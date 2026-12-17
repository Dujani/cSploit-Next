package org.csploit.android.services

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView

import androidx.core.content.FileProvider

import org.csploit.android.BuildConfig
import org.json.JSONObject

import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

/** Diálogo al abrir si hay APK nueva en Dujani/cSploit-Next.
 *  Solo descarga/instala si el usuario pulsa Descargar. */
class AppReleaseChecker private constructor() {

    companion object {
        private var checked = false

        @Synchronized
        @JvmStatic
        fun check(activity: Activity?) {
            if (checked || activity == null) return
            checked = true
            Thread(Runnable {
                try {
                    val c = URL(
                        "https://api.github.com/repos/Dujani/cSploit-Next/releases/latest"
                    ).openConnection() as HttpURLConnection
                    c.connectTimeout = 10000
                    c.readTimeout = 15000
                    c.setRequestProperty(
                        "Accept", "application/vnd.github+json"
                    )
                    if (c.responseCode != 200) return@Runnable
                    val sb = StringBuilder()
                    BufferedReader(
                        InputStreamReader(
                            c.inputStream, StandardCharsets.UTF_8
                        )
                    ).use { r ->
                        var line: String?
                        while (r.readLine().also { line = it } != null)
                            sb.append(line)
                    }
                    val rel = JSONObject(sb.toString())
                    val tag = rel.optString("tag_name", "")
                        .replaceFirst(Regex("^v"), "")
                    if (!isNewer(tag, BuildConfig.VERSION_NAME))
                        return@Runnable
                    val assets = rel.optJSONArray("assets")
                    var url: String? = null
                    var size = 0L
                    if (assets != null) {
                        for (i in 0 until assets.length()) {
                            val a = assets.getJSONObject(i)
                            if (a.optString("name", "")
                                    .endsWith(".apk")
                            ) {
                                url = a.optString(
                                    "browser_download_url", ""
                                )
                                size = a.optLong("size", 0)
                                break
                            }
                        }
                    }
                    if (url == null || !url.startsWith(
                            "https://github.com/Dujani/cSploit-Next/"
                        )
                    ) return@Runnable
                    val downloadUrl = url
                    val total = size
                    activity.runOnUiThread {
                        if (activity.isFinishing) return@runOnUiThread
                        AlertDialog.Builder(activity)
                            .setTitle("Nueva versión de cSploit")
                            .setMessage(
                                "Hay una versión nueva en el repositorio: " + tag +
                                        "\nInstalada: " +
                                        BuildConfig.VERSION_NAME +
                                        "\n¿Descargarla e instalarla ahora?"
                            )
                            .setPositiveButton("Descargar") { _, _ ->
                                download(
                                    activity, downloadUrl, total, tag
                                )
                            }
                            .setNegativeButton("Ahora no", null)
                            .show()
                    }
                } catch (ignored: Exception) {
                }
            }, "AppReleaseChecker").start()
        }

        @JvmStatic
        internal fun isNewer(remote: String?, local: String?): Boolean {
            val r = parts(remote)
            val l = parts(local)
            for (i in 0 until Math.max(r.size, l.size)) {
                val rv = if (i < r.size) r[i] else 0
                val lv = if (i < l.size) l[i] else 0
                if (rv != lv) return rv > lv
            }
            return false
        }

        private fun parts(v: String?): IntArray {
            val clean = if (v == null) ""
            else v.split(Regex("[-+]"))[0]
            val s = clean.split(Regex("\\."))
            val out = IntArray(s.size)
            for (i in s.indices)
                try {
                    out[i] = Integer.parseInt(
                        s[i].replace(Regex("[^0-9]"), "")
                    )
                } catch (e: Exception) {
                    out[i] = 0
                }
            return out
        }

        private fun download(
            activity: Activity, url: String,
            total: Long, tag: String
        ) {
            val bar = ProgressBar(
                activity, null,
                android.R.attr.progressBarStyleHorizontal
            )
            bar.max = 100
            val label = TextView(activity)
            label.text = "Descargando… 0 %"
            val box = LinearLayout(activity)
            box.orientation = LinearLayout.VERTICAL
            box.setPadding(48, 32, 48, 16)
            box.addView(label)
            box.addView(bar)
            val dialog = AlertDialog.Builder(activity)
                .setTitle("Descargando cSploit " + tag).setView(box)
                .setCancelable(false).create()
            dialog.show()
            Thread(Runnable {
                try {
                    val out = File(
                        activity.cacheDir, "csploit-" + tag + ".apk"
                    )
                    val c = URL(url).openConnection()
                            as HttpURLConnection
                    c.connectTimeout = 15000
                    c.readTimeout = 30000
                    val expected = if (total > 0) total
                    else c.contentLengthLong
                    var done = 0L
                    val buf = ByteArray(65536)
                    c.inputStream.use { input ->
                        FileOutputStream(out).use { fos ->
                            var n: Int
                            while (input.read(buf).also { n = it } > 0) {
                                fos.write(buf, 0, n)
                                done += n
                                val pct = if (expected > 0)
                                    Math.min(
                                        100, done * 100 / expected
                                    ).toInt() else 0
                                activity.runOnUiThread {
                                    bar.progress = pct
                                    label.text =
                                        "Descargando… " + pct + " %"
                                }
                            }
                        }
                    }
                    activity.runOnUiThread {
                        bar.progress = 100
                        label.text = "Descargando… 100 %"
                        dialog.dismiss()
                        val uri = FileProvider.getUriForFile(
                            activity,
                            BuildConfig.APPLICATION_ID + ".fileprovider",
                            out
                        )
                        val intent = Intent(Intent.ACTION_VIEW)
                            .setDataAndType(
                                uri,
                                "application/vnd.android.package-archive"
                            )
                            .addFlags(
                                Intent.FLAG_GRANT_READ_URI_PERMISSION or
                                        Intent.FLAG_ACTIVITY_NEW_TASK
                            )
                        activity.startActivity(intent)
                    }
                } catch (e: Exception) {
                    activity.runOnUiThread {
                        dialog.dismiss()
                        AlertDialog.Builder(activity).setTitle("Error")
                            .setMessage(
                                "No se pudo descargar la actualización: " +
                                        e.message
                            )
                            .setPositiveButton("Aceptar", null).show()
                    }
                }
            }, "AppReleaseDownload").start()
        }
    }
}
