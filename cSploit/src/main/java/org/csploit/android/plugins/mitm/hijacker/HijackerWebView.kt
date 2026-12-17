/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *
 * dSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * dSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with dSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.plugins.mitm.hijacker

import android.annotation.TargetApi
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.util.Patterns
import android.view.KeyEvent
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.Window
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.webkit.CookieManager
import android.webkit.CookieSyncManager
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import org.csploit.android.R
import org.csploit.android.core.System
import org.csploit.android.gui.BrandHeader
import java.util.Locale

open class HijackerWebView : AppCompatActivity() {

    private var mSettings: WebSettings? = null
    private var mWebView: WebView? = null
    private var mProgressBar: ProgressBar? = null
    private var mURLet: EditText? = null

    /** Carga manual desde la barra de URL: solo http/https. */
    private fun loadManualUrl(raw: String?) {
        if (raw == null || mWebView == null)
            return
        var url = raw.trim()
        if (url.isEmpty() || url.indexOf(' ') >= 0)
            return
        if (!isHttpUrl(url)) {
            // Sin esquema se asume http; cualquier otro esquema
            // (file:, javascript:, data:, intent:, content:...) se rechaza.
            if (url.contains("://") || url.matches(Regex("(?i)^[a-z][a-z0-9+.-]*:.*")))
                return
            url = "http://" + url
        }
        val host = url.substring(url.indexOf("://") + 3)
        var cut = host.length
        for (c in charArrayOf('/', '?', '#', ':')) {
            val i = host.indexOf(c)
            if (i >= 0 && i < cut)
                cut = i
        }
        if (!isValidDomain(host.substring(0, cut)))
            return
        mWebView!!.loadUrl(url)
    }

    /** Borra todas las cookies (antes de inyectar sesion y al destruir). */
    private fun clearCookies() {
        try {
            val cm = CookieManager.getInstance()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                cm.removeAllCookies(null)
                cm.flush()
            } else {
                CookieSyncManager.createInstance(this)
                cm.removeAllCookie()
                CookieSyncManager.getInstance().sync()
            }
        } catch (ignored: Exception) {
            // limpiar cookies nunca debe tumbar la actividad
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        if (isDark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        super.onCreate(savedInstanceState)
        supportRequestWindowFeature(Window.FEATURE_INDETERMINATE_PROGRESS)
        supportRequestWindowFeature(Window.FEATURE_PROGRESS)
        setTitle(System.getCurrentTarget().toString() + " > MITM > Session Hijacker")
        setContentView(R.layout.plugin_mitm_hijacker_webview)
        BrandHeader.installActionBar(this, getTitle())

        mWebView = findViewById<WebView>(R.id.webView)
        mWebView!!.setScrollBarStyle(View.SCROLLBARS_INSIDE_OVERLAY)
        mProgressBar = findViewById<ProgressBar>(R.id.webprogress)
        mURLet = findViewById<EditText>(R.id.url)
        mProgressBar!!.setVisibility(View.GONE)
        mProgressBar!!.setMax(100)
        mSettings = mWebView!!.getSettings()

        mSettings!!.setJavaScriptEnabled(true)
        mSettings!!.setJavaScriptCanOpenWindowsAutomatically(false)
        mSettings!!.setAllowFileAccess(false)
        mSettings!!.setAllowContentAccess(false)
        mSettings!!.setAllowFileAccessFromFileURLs(false)
        mSettings!!.setAllowUniversalAccessFromFileURLs(false)
        mSettings!!.setBuiltInZoomControls(true)
        mSettings!!.setUserAgentString(DEFAULT_USER_AGENT)
        mSettings!!.setUseWideViewPort(true)

        mURLet!!.setOnEditorActionListener(object : TextView.OnEditorActionListener {
            override fun onEditorAction(v: TextView?, actionId: Int, event: KeyEvent?): Boolean {
                if (actionId == EditorInfo.IME_ACTION_DONE || actionId == EditorInfo.IME_ACTION_NEXT) {
                    loadManualUrl(mURLet!!.getText().toString())
                    val imm = getSystemService(Context.INPUT_METHOD_SERVICE)
                        as InputMethodManager
                    imm.hideSoftInputFromWindow(mWebView!!.getWindowToken(), 0)
                    mWebView!!.requestFocus()
                    return true
                }
                return false
            }
        })

        mURLet!!.setOnKeyListener(object : View.OnKeyListener {
            override fun onKey(v: View?, keyCode: Int, event: KeyEvent?): Boolean {
                if (event!!.getAction() == KeyEvent.ACTION_DOWN
                    && event.getKeyCode() == KeyEvent.KEYCODE_ENTER
                ) {
                    loadManualUrl(mURLet!!.getText().toString())
                    val imm = getSystemService(Context.INPUT_METHOD_SERVICE)
                        as InputMethodManager
                    imm.hideSoftInputFromWindow(mWebView!!.getWindowToken(), 0)
                    mWebView!!.requestFocus()
                    return true
                }
                return false
            }
        })

        mWebView!!.setWebViewClient(object : WebViewClient() {
            @Deprecated("Deprecated in Java")
            override fun shouldOverrideUrlLoading(view: WebView?, url: String?): Boolean {
                if (isHttpUrl(url)) {
                    view!!.loadUrl(url!!)
                    mURLet!!.setText(url)
                }
                return true
            }

            @TargetApi(Build.VERSION_CODES.LOLLIPOP)
            override fun shouldOverrideUrlLoading(
                view: WebView?,
                request: WebResourceRequest?
            ): Boolean {
                val url = if (request != null && request.getUrl() != null)
                    request.getUrl().toString() else null
                if (isHttpUrl(url)) {
                    view!!.loadUrl(url!!)
                    mURLet!!.setText(url)
                }
                return true
            }
        })

        mWebView!!.setWebChromeClient(object : WebChromeClient() {

            override fun onProgressChanged(view: WebView?, progress: Int) {
                // Fiel al Java: el ';' tras el if lo dejaba vacio y el
                // bloque siguiente se ejecutaba siempre.
                if ((mWebView != null) && (mURLet != null) && (progress == 0)) {
                }
                run {
                    getSupportActionBar()!!.setSubtitle(mWebView!!.getUrl())
                    mURLet!!.setText(mWebView!!.getUrl())
                }

                if (mProgressBar != null) {
                    mProgressBar!!.setVisibility(View.VISIBLE)
                    // Normalize our progress along the progress bar's scale

                    mProgressBar!!.setProgress(progress)

                    if (progress == 100) {
                        mProgressBar!!.setVisibility(View.GONE)
                    }
                }
            }
        })

        // Limpiar cualquier sesion anterior antes de inyectar la nueva.
        clearCookies()

        val session = System.getCustomData() as Session?
        if (session != null) {
            var domain: String? = null
            var rawcookie: String? = null

            for (cookie in session.mCookies!!.values) {
                val cookieDomain = normalizeDomain(cookie.getDomain())
                val name = cookie.getName()
                val value = cookie.getValue()
                // Dominio validado y sin inyeccion de atributos via nombre/valor.
                if (cookieDomain == null || name == null || value == null
                    || name.contains(";") || name.contains("=") || name.contains(" ")
                    || value.contains(";") || value.contains("\r") || value.contains("\n")
                )
                    continue
                domain = cookieDomain
                rawcookie = name + "=" + value +
                    "; domain=" + domain + "; path=/" +
                    (if (session.mHTTPS) ";secure" else "")

                CookieManager.getInstance().setCookie(
                    (if (session.mHTTPS) "https" else "http") + "://" + domain, rawcookie
                )
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                val cm = CookieManager.getInstance()
                cm.flush()
            } else {
                CookieSyncManager.getInstance().startSync()
            }

            if (session.mUserAgent != null
                && session.mUserAgent!!.isEmpty() == false
            )
                mSettings!!.setUserAgentString(session.mUserAgent)

            if (domain != null && isValidDomain(domain)) {
                var url = (if (session.mHTTPS) "https" else "http") + "://"

                if (!Patterns.IP_ADDRESS.matcher(domain).matches()
                    && !domain.startsWith("www.")
                )
                    url += "www."

                url += domain

                if (isHttpUrl(url)) {
                    mWebView!!.loadUrl(url)
                    mWebView!!.requestFocus()
                }
            }
        }
    }

    override fun onDestroy() {
        // No dejar la sesion inyectada en el CookieManager global.
        clearCookies()
        if (mWebView != null) {
            mWebView!!.stopLoading()
            mWebView!!.destroy()
            mWebView = null
        }
        super.onDestroy()
    }

    override fun onResume() {
        super.onResume()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            val cm = CookieManager.getInstance()
            cm.flush()
        } else {
            CookieSyncManager.getInstance().startSync()
        }
    }

    override fun onPause() {
        super.onPause()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            val cm = CookieManager.getInstance()
            cm.flush()
        } else {
            CookieSyncManager.getInstance().startSync()
        }
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        val inflater: MenuInflater = getMenuInflater()
        inflater.inflate(R.menu.browser, menu)
        return super.onCreateOptionsMenu(menu)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.getItemId()) {
            android.R.id.home -> {
                mWebView = null
                onBackPressed()

                return true
            }

            R.id.back -> {
                if (mWebView!!.canGoBack())
                    mWebView!!.goBack()

                return true
            }

            R.id.forward -> {
                if (mWebView!!.canGoForward())
                    mWebView!!.goForward()

                return true
            }

            R.id.reload -> {
                mWebView!!.reload()

                // Fiel al Java: sin break, caia al default.
                return super.onOptionsItemSelected(item)
            }

            else -> return super.onOptionsItemSelected(item)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (mWebView != null && mWebView!!.canGoBack())
            mWebView!!.goBack()
        else {
            if (mWebView != null)
                mWebView!!.stopLoading()

            super.onBackPressed()
            overridePendingTransition(R.anim.fadeout, R.anim.fadein)
        }
    }

    companion object {
        private const val DEFAULT_USER_AGENT: String =
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_7_5) AppleWebKit/537.4 (KHTML, like Gecko) Chrome/22.0.1229.94 Safari/537.4"

        /** Solo se permite navegar a http/https. */
        private fun isHttpUrl(url: String?): Boolean {
            if (url == null)
                return false
            val lower = url.trim().lowercase(Locale.US)
            return (lower.startsWith("http://") || lower.startsWith("https://"))
                && lower.indexOf(' ') < 0
        }

        /** Hostname o IPv4 valido, sin /, ?, @, espacios ni puerto. */
        private fun isValidDomain(domain: String?): Boolean {
            if (domain == null)
                return false
            val d = if (domain.startsWith(".")) domain.substring(1) else domain
            if (d.isEmpty() || d.length > 253)
                return false
            if (Patterns.IP_ADDRESS.matcher(d).matches())
                return true
            return d.matches(
                Regex("(?i)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")
            )
        }

        private fun normalizeDomain(domain: String?): String? {
            if (domain == null)
                return null
            var d = domain.trim().lowercase(Locale.US)
            if (d.startsWith("."))
                d = d.substring(1)
            return if (isValidDomain(d)) d else null
        }
    }
}
