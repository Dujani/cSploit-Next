package org.csploit.android.update

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.core.content.FileProvider
import org.csploit.android.BuildConfig
import org.csploit.android.R
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import java.io.File

/**
 * an APK update
 */
class ApkUpdate(
    context: Context,
    url: String?,
    version: String?
) : Update() {

    // Update es Serializable y viaja en intents: el Context no debe viajar.
    @Transient
    private var mContext: Context? = null

    init {
        this.url = url
        this.version = version
        this.mContext = context
        name = assetNameFor(
            url,
            java.lang.String.format("cSploit-%s.apk", version)
        )
        path = privateDownloadPath(context, name)
        manifestUrl = manifestUrlFor(url)
        prompt = java.lang.String.format(
            context.getString(R.string.new_apk_found), version
        )
    }

    fun setContext(context: Context?) {
        this.mContext = context
    }

    override fun haveIntent(): Boolean {
        return true
    }

    fun buildIntent(context: Context?): Intent {
        val intent = Intent(Intent.ACTION_VIEW)
        val apk = File(path!!)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            // API >= 24: Uri.fromFile lanza FileUriExposedException; usar
            // FileProvider con permiso de lectura temporal para el instalador.
            var ctx = context ?: mContext
            if (ctx == null)
                ctx = System.getContext()
            if (ctx != null) {
                val uri = FileProvider.getUriForFile(
                    ctx, FILE_PROVIDER_AUTHORITY, apk
                )
                intent.setDataAndType(
                    uri, "application/vnd.android.package-archive"
                )
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            } else {
                Logger.error("ApkUpdate: no context available for FileProvider")
                intent.type = "application/vnd.android.package-archive"
            }
        } else {
            // Solo API < 24: fallback historico.
            intent.setDataAndType(
                Uri.fromFile(apk),
                "application/vnd.android.package-archive"
            )
        }
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return intent
    }

    override fun buildIntent(): Intent {
        // Llamantes sin Context (UpdateService): transient o System.getContext().
        return buildIntent(mContext ?: System.getContext())
    }

    companion object {
        /** Debe coincidir con android:authorities del FileProvider del manifiesto. */
        @JvmField
        val FILE_PROVIDER_AUTHORITY: String =
            BuildConfig.APPLICATION_ID + ".fileprovider"
    }
}
