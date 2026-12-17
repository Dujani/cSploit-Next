/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *             Massimo Dragano aka tux_mind <massimo.dragano@gmail.com>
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

package org.csploit.android.net

import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.net.MalformedURLException
import java.net.URL
import java.security.InvalidKeyException
import java.util.Locale

/**
 * This class parses JSON from api.github.com
 * @see <a href="https://developer.github.com/v3/">github documentation</a>
 */
open class GitHubParser(
    @JvmField val username: String?,
    @JvmField val project: String?
) {

    private var mBranches: JSONArray? = null
    private var mReleases: JSONArray? = null
    private var mBranch: JSONObject? = null
    private var mLastCommit: JSONObject? = null
    private var mLastRelease: JSONObject? = null

    private var mTagFilter: String? = null

    @Throws(IOException::class, JSONException::class)
    private fun fetchReleases() {
        val releases: JSONArray
        var release: JSONObject
        var found: Boolean

        releases = JSONArray(
            String(
                RemoteReader.fetch(
                    String.format(RELEASES_URL, username, project)
                )
            )
        )

        mReleases = JSONArray()
        found = false

        for (i in 0 until releases.length()) {
            release = releases.getJSONObject(i)

            if (release.getBoolean("draft") || release.getBoolean("prerelease"))
                continue

            if (mTagFilter != null) {
                val tag = release.getString("tag_name")

                if (!tag.matches(mTagFilter!!.toRegex()))
                    continue
            }

            if (!found) {
                mLastRelease = release
                found = true
            }
            mReleases!!.put(release)
        }
    }

    @Throws(IOException::class, JSONException::class)
    private fun fetchBranches() {
        mBranches = JSONArray(
            String(
                RemoteReader.fetch(
                    String.format(BRANCHES_URL, username, project)
                )
            )
        )
    }

    @Synchronized
    @Throws(JSONException::class, IOException::class)
    open fun getReleasesTags(): Array<String> {
        if (mReleases == null)
            fetchReleases()

        val result = Array(mReleases!!.length()) { "" }

        for (i in 0 until mReleases!!.length()) {
            result[i] = (mReleases!!.getJSONObject(i)).getString("tag_name")
        }

        return result
    }

    @Synchronized
    @Throws(JSONException::class, IOException::class, IndexOutOfBoundsException::class)
    open fun getReleaseBody(index: Int): String {
        if (mReleases == null)
            fetchReleases()

        return mReleases!!.getJSONObject(index).getString("body")
    }

    @Synchronized
    @Throws(JSONException::class, IOException::class)
    open fun getReleaseBody(tag_name: String?): String {
        var release: JSONObject
        var current: String
        if (mReleases == null)
            fetchReleases()

        for (i in 0 until mReleases!!.length()) {
            release = mReleases!!.getJSONObject(i)
            current = release.getString("tag_name")
            if (current == tag_name || current == "v" + tag_name)
                return release.getString("body")
        }

        throw JSONException(String.format("release '%s' not found", tag_name))
    }

    @Synchronized
    @Throws(JSONException::class, IOException::class)
    open fun getLastReleaseVersion(): String? {
        if (mLastRelease == null)
            fetchReleases()

        if (mLastRelease == null)
            return null

        val name = mLastRelease!!.getString("tag_name")

        return if (name.startsWith("v")) name.substring(1) else name
    }

    @Synchronized
    @Throws(JSONException::class, IOException::class)
    open fun getLastReleaseAssetUrl(): String? {
        if (mLastRelease == null)
            fetchReleases()

        if (mLastRelease == null)
            return null

        val assets: JSONArray = mLastRelease!!.getJSONArray("assets")

        if (assets.length() == 0) {
            return null
        }

        val url = assets.getJSONObject(0).getString("browser_download_url")
        // Fase 1: nunca devolver una URL de descarga fuera de la lista blanca
        // https/GitHub, aunque venga en la respuesta de la API.
        return if (isAllowedDownloadUrl(url)) url else null
    }

    /**
     * if the last release of this repo has an assets that match {@code assetFilter}
     * this function will return it's downloadable URL
     *
     * @param assetFilter asset must have this inside it's name
     * @return the found asset URL
     */
    @Synchronized
    @Throws(JSONException::class, IOException::class)
    open fun getLastReleaseAssetUrl(assetFilter: String): String? {
        if (mLastRelease == null)
            fetchReleases()

        if (mLastRelease == null)
            return null

        val assets: JSONArray = mLastRelease!!.getJSONArray("assets")

        for (i in 0 until assets.length()) {
            val item: JSONObject = assets.getJSONObject(i)

            if (item.getString("name").contains(assetFilter)) {
                val url = item.getString("browser_download_url")
                // Fase 1: descartar assets cuya URL no sea https de un host
                // GitHub permitido y seguir buscando otro asset válido.
                if (isAllowedDownloadUrl(url))
                    return url
            }
        }

        return null
    }

    @Synchronized
    @Throws(JSONException::class, IOException::class)
    open fun getBranches(): Array<String> {
        if (mBranches == null)
            fetchBranches()

        val result = Array(mBranches!!.length()) { "" }

        for (i in 0 until mBranches!!.length()) {
            result[i] = (mBranches!!.getJSONObject(i).getString("name"))
        }

        return result
    }

    @Synchronized
    @Throws(InvalidKeyException::class, JSONException::class, IOException::class)
    open fun setBranch(branch: String?) {
        if (mBranches == null)
            fetchBranches()

        for (i in 0 until mBranches!!.length()) {
            if ((mBranches!!.getJSONObject(i)).getString("name") == branch) {
                mBranch = (mBranches!!.getJSONObject(i))
                mLastCommit = mBranch!!.getJSONObject("commit")
                return
            }
        }
        throw InvalidKeyException("branch '" + branch + "' not found")
    }

    @Synchronized
    @Throws(JSONException::class)
    open fun getBranch(): String? {
        if (mBranch == null) {
            Logger.debug("no branch has been selected yet")
            return null
        }
        return mBranch!!.getString("name")
    }

    @Synchronized
    @Throws(JSONException::class, IllegalStateException::class)
    open fun getLastCommitSha(): String {
        if (mLastCommit == null)
            throw IllegalStateException("no branch has been selected yet")
        return mLastCommit!!.getString("sha")
    }

    @Synchronized
    @Throws(JSONException::class, IllegalStateException::class)
    open fun getZipballUrl(): String? {
        if (mBranch == null)
            throw IllegalStateException("no branch has been selected yet")
        val branch = mBranch!!.getString("name")
        // Fase 1: usuario/proyecto vienen de ajustes y la rama de la API; si
        // alguno pudiera inyectar otro path, query o fragmento en la URL
        // construida, no devolver ninguna URL.
        if (!isSafeUrlPathComponent(username) || username!!.contains("/") ||
            !isSafeUrlPathComponent(project) || project!!.contains("/") ||
            !isSafeUrlPathComponent(branch)
        )
            return null
        val url = String.format(ZIPBALL_URL, username, project, branch)
        return if (isAllowedDownloadUrl(url)) url else null
    }

    @Synchronized
    @Throws(JSONException::class, IllegalStateException::class)
    open fun getZipballName(): String {
        if (mBranch == null)
            throw IllegalStateException("no branch has been selected yet")
        return String.format("%s.zip", mBranch!!.getString("name"))
    }

    @Synchronized
    @Throws(JSONException::class, IllegalStateException::class)
    open fun getZipballRoot(): String {
        if (mBranch == null)
            throw IllegalStateException("no branch has been selected yet")
        return String.format("%s-%s/", project, mBranch!!.getString("name"))
    }

    @Synchronized
    open fun reset() {
        mLastCommit = null
        mBranch = null
        mBranches = null
        mLastRelease = null
    }

    companion object {
        private const val BRANCHES_URL = "https://api.github.com/repos/%s/%s/branches"
        private const val RELEASES_URL = "https://api.github.com/repos/%s/%s/releases"
        private const val ZIPBALL_URL = "https://github.com/%s/%s/archive/%s.zip"

        private var msfRepo = GitHubParser("cSploit", "android.MSF")
        private var cSploitRepo = GitHubParser("cSploit", "android")
        private var coreRepo = GitHubParser("cSploit", "android.native")
        private var rubyRepo = GitHubParser("cSploit", "android.native.ruby")

        @JvmStatic
        @Synchronized
        fun getMsfRepo(): GitHubParser {
            val customUsername =
                System.getSettings().getString("MSF_GITHUB_USERNAME", "cSploit")
            val customProject =
                System.getSettings().getString("MSF_GITHUB_PROJECT", "android.MSF")

            if (customUsername != msfRepo.username || customProject != msfRepo.project) {
                msfRepo = GitHubParser(customUsername, customProject)
            }

            msfRepo.mTagFilter = ".*csploit.*"

            return msfRepo
        }

        @JvmStatic
        fun getcSploitRepo(): GitHubParser {
            return cSploitRepo
        }

        @JvmStatic
        fun getCoreRepo(): GitHubParser {
            return coreRepo
        }

        @JvmStatic
        fun getRubyRepo(): GitHubParser {
            return rubyRepo
        }

        @JvmStatic
        fun resetAll() {
            cSploitRepo.reset()
            coreRepo.reset()
            rubyRepo.reset()
            msfRepo.reset()
        }

        /**
         * Fase 1: una URL de descarga de actualización solo es aceptable si es
         * https y su host es github.com, api.github.com, codeload.github.com o
         * un subdominio de githubusercontent.com (p. ej.
         * objects.githubusercontent.com, destino habitual de las redirecciones
         * de los assets). Se rechazan credenciales embebidas y puertos no
         * estándar. UpdateService aplica esta misma regla a la URL inicial y a
         * cada redirección antes de seguirla.
         *
         * @param urlString URL a validar, puede ser null
         * @return true si la URL cumple la regla anterior
         */
        @JvmStatic
        fun isAllowedDownloadUrl(urlString: String?): Boolean {
            if (urlString == null)
                return false
            return try {
                isAllowedDownloadUrl(URL(urlString))
            } catch (e: MalformedURLException) {
                false
            }
        }

        /**
         * @see #isAllowedDownloadUrl(String)
         */
        @JvmStatic
        fun isAllowedDownloadUrl(url: URL?): Boolean {
            if (url == null)
                return false
            if (!"https".equals(url.protocol, ignoreCase = true))
                return false
            if (url.userInfo != null)
                return false
            val port: Int = url.port
            if (port != -1 && port != 443)
                return false
            var host: String? = url.host
            if (host == null || host.isEmpty())
                return false
            host = host.lowercase(Locale.US)
            return host == "github.com" ||
                    host == "api.github.com" ||
                    host == "codeload.github.com" ||
                    host.endsWith(".githubusercontent.com")
        }

        private fun isSafeUrlPathComponent(value: String?): Boolean {
            if (value == null || value.isEmpty())
                return false
            if (value.startsWith("/") || value.startsWith(".") || value.contains(".."))
                return false
            for (i in value.indices) {
                val c = value[i]
                if (c <= ' ' || c == '?' || c == '#' || c == '\\' || c == '%' ||
                    c == '@' || c == ':'
                )
                    return false
            }
            return true
        }
    }
}
