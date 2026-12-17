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
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.LinearLayout.LayoutParams
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class ChoiceDialog(
    activity: FragmentActivity,
    title: String?,
    choices: Array<String>,
    listener: ChoiceDialogListener?
) : AlertDialog(activity) {

    fun interface ChoiceDialogListener {
        fun onChoice(choice: Int)
    }

    init {
        setTitle(title)

        setIcon(R.drawable.ic_hex_tools)

        val layout = LinearLayout(activity)

        layout.setPadding(10, 10, 10, 10)

        for (i in choices.indices) {
            val choice = Button(activity)

            choice.layoutParams = LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT, 0.5f
            )
            choice.tag = "" + i
            choice.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    this@ChoiceDialog.dismiss()
                    listener!!.onChoice(
                        Integer.parseInt(v.tag as String)
                    )
                }
            })

            choice.text = choices[i]
            layout.addView(choice)
        }

        setView(layout)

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
