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

import android.content.DialogInterface
import android.text.Html
import android.text.method.LinkMovementMethod
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class FatalDialog(
    title: String?,
    message: String?,
    html: Boolean,
    activity: FragmentActivity
) : AlertDialog(activity) {

    constructor(
        title: String?,
        message: String?,
        activity: FragmentActivity
    ) : this(title, message, false, activity)

    init {
        setTitle(title)

        setIcon(R.drawable.ic_hex_warning)

        if (!html)
            setMessage(message)
        else {
            val text = TextView(activity)

            text.movementMethod = LinkMovementMethod.getInstance()
            text.text = Html.fromHtml(message!!)
            text.setPadding(10, 10, 10, 10)

            setView(text)
        }

        setCancelable(false)
        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    activity.finish()
                }
            }
        )
    }
}
