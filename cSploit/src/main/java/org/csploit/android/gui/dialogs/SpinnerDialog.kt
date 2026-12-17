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
import android.view.View
import android.widget.AdapterView
import android.widget.AdapterView.OnItemSelectedListener
import android.widget.ArrayAdapter
import android.widget.Spinner
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class SpinnerDialog(
    title: String?,
    message: String?,
    items: Array<String>,
    default_index: Int,
    activity: FragmentActivity,
    listener: SpinnerDialogListener?
) : AlertDialog(activity) {

    private var mSelected: Int = 0

    fun interface SpinnerDialogListener {
        fun onItemSelected(index: Int)
    }

    constructor(
        title: String?,
        message: String?,
        items: Array<String>,
        activity: FragmentActivity,
        listener: SpinnerDialogListener?
    ) : this(title, message, items, 0, activity, listener)

    init {
        val mSpinner = Spinner(activity)
        mSpinner.adapter = ArrayAdapter<String>(
            activity, android.R.layout.simple_spinner_item, items
        )

        mSpinner.onItemSelectedListener = object : OnItemSelectedListener {
            override fun onItemSelected(
                adapter: AdapterView<*>?,
                view: View?,
                position: Int,
                id: Long
            ) {
                mSelected = position
            }

            override fun onNothingSelected(arg0: AdapterView<*>?) {
            }
        }

        mSpinner.setSelection(default_index)

        setTitle(title)

        setIcon(R.drawable.ic_hex_tools)
        setMessage(message)
        setView(mSpinner)

        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    listener!!.onItemSelected(mSelected)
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
