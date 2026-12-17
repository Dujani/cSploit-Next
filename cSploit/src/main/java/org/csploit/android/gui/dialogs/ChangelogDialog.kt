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
package org.csploit.android.gui.dialogs

import android.annotation.SuppressLint
import android.app.ProgressDialog
import android.content.DialogInterface
import android.text.Html
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import org.csploit.android.R
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.GitHubParser
import org.json.JSONException
import java.io.IOException

@SuppressLint("SetJavaScriptEnabled")
class ChangelogDialog(activity: AppCompatActivity) : AlertDialog(activity) {
    private val ERROR_HTML: String =
        context.getString(R.string.something_went_wrong_changelog)

    private var mLoader: ProgressDialog? = null

    init {
        setTitle("Changelog")

        setIcon(R.drawable.ic_hex_info)

        val view = TextView(activity)

        setView(view)
        if (mLoader == null)
            mLoader = ProgressDialog.show(
                activity, "",
                context.getString(R.string.loading_changelog)
            )

        try {
            view.text = GitHubParser.getcSploitRepo()
                .getReleaseBody(System.getAppVersionName())
        } catch (e: JSONException) {
            view.text = Html.fromHtml(
                ERROR_HTML.replace("{DESCRIPTION}", e.message!!)
            )
            System.errorLogging(e)
        } catch (e: IOException) {
            view.text = Html.fromHtml(
                ERROR_HTML.replace("{DESCRIPTION}", e.message!!)
            )
            Logger.error(e.message)
        }

        mLoader!!.dismiss()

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
