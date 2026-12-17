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
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class ConfirmDialog(
    title: String?,
    message: CharSequence?,
    activity: FragmentActivity,
    confirmDialogListener: ConfirmDialogListener?
) : AlertDialog(activity) {

    interface ConfirmDialogListener {
        fun onConfirm()

        fun onCancel()
    }

    init {
        setTitle(title)

        setIcon(R.drawable.ic_hex_check)
        // Desplazable y acotado: con listas largas de actualizaciones
        // setMessage dejaba SI/NO fuera de pantalla/sin responder.
        setView(DialogMessages.scrollable(activity, message))

        val listener = confirmDialogListener

        setButton(
            DialogInterface.BUTTON_POSITIVE,
            activity.getString(R.string.yes),
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    dialog.dismiss()
                    listener!!.onConfirm()
                }
            }
        )

        setButton(
            DialogInterface.BUTTON_NEGATIVE,
            activity.getString(R.string.no),
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    dialog.dismiss()
                    listener!!.onCancel()
                }
            }
        )
    }
}
