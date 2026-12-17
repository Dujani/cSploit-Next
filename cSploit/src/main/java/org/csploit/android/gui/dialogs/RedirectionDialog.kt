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
import android.view.LayoutInflater
import android.view.View
import android.widget.EditText
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import org.csploit.android.R

class RedirectionDialog(
    title: String?,
    activity: AppCompatActivity,
    listener: RedirectionDialogListener?
) : AlertDialog(activity) {

    fun interface RedirectionDialogListener {
        fun onInputEntered(address: String, port: String)
    }

    init {
        val view: View = LayoutInflater.from(activity)
            .inflate(R.layout.plugin_mitm_redirect_dialog, null)

        setTitle(title)

        setIcon(R.drawable.ic_hex_mitm_redirect)
        setView(view)

        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    assert(view != null)
                    val address =
                        (view.findViewById(R.id.redirAddress) as EditText)
                            .text.toString() + "".trim()
                    val port =
                        (view.findViewById(R.id.redirPort) as EditText)
                            .text.toString() + "".trim()

                    listener!!.onInputEntered(address, port)
                }
            }
        )

        setButton(
            DialogInterface.BUTTON_NEGATIVE,
            activity.getString(R.string.cancel_dialog),
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    dialog.dismiss()
                }
            }
        )
    }
}
