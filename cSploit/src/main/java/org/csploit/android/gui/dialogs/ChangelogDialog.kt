package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import android.text.Html
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.csploit.android.R
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.GitHubParser
import org.json.JSONException
import java.io.IOException

class ChangelogDialog(activity: AppCompatActivity) : AlertDialog(activity) {
    private val ERROR_HTML: String =
        context.getString(R.string.something_went_wrong_changelog)

    private var changelogText by mutableStateOf("")

    init {
        setTitle("Changelog")

        setIcon(R.drawable.ic_hex_info)

        setView(DialogMessages.composeView(activity) {
            DialogMessages.MessageText(changelogText)
        })

        try {
            changelogText = GitHubParser.getcSploitRepo()
                .getReleaseBody(System.getAppVersionName()) ?: ""
        } catch (e: JSONException) {
            changelogText = Html.fromHtml(
                ERROR_HTML.replace("{DESCRIPTION}", e.message!!)
            ).toString()
            System.errorLogging(e)
        } catch (e: IOException) {
            changelogText = Html.fromHtml(
                ERROR_HTML.replace("{DESCRIPTION}", e.message!!)
            ).toString()
            Logger.error(e.message)
        }

        setCancelable(false)
        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    dialog.dismiss()
                }
            }
        )
    }
}
