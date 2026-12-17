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
import android.text.InputType
import android.widget.EditText
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class InputDialog(
    title: String?,
    message: String?,
    text: String?,
    editable: Boolean,
    password: Boolean,
    activity: FragmentActivity,
    inputDialogListener: InputDialogListener?
) : AlertDialog(activity) {

    private lateinit var mEditText: EditText

    fun interface InputDialogListener {
        fun onInputEntered(input: String)
    }

    constructor(
        title: String?,
        message: String?,
        activity: FragmentActivity,
        inputDialogListener: InputDialogListener?
    ) : this(title, message, null, true, false, activity, inputDialogListener)

    init {
        mEditText = EditText(activity)

        if (text != null)
            mEditText.setText(text)

        mEditText.isEnabled = editable
        mEditText.maxHeight = 250

        if (password)
            mEditText.inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_VARIATION_PASSWORD

        setTitle(title)

        setIcon(R.drawable.ic_hex_edit)
        setMessage(message)

        setView(mEditText, 40, 0, 40, 0)

        val listener = inputDialogListener
        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    if (listener != null)
                        listener.onInputEntered(
                            mEditText.text.toString() + ""
                        )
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
