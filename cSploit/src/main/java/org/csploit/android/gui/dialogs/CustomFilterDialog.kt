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
import java.util.ArrayList

class CustomFilterDialog(
    title: String?,
    activity: AppCompatActivity,
    listener: CustomFilterDialogListener?
) : AlertDialog(activity) {

    fun interface CustomFilterDialogListener {
        fun onInputEntered(from: ArrayList<String>, to: ArrayList<String>)
    }

    init {
        val view: View = LayoutInflater.from(activity)
            .inflate(R.layout.plugin_mitm_filter_dialog, null)

        setTitle(title)

        setIcon(R.drawable.ic_hex_filter)
        setView(view)

        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    assert(view != null)
                    val f0 = (view.findViewById(R.id.fromText0) as EditText)
                        .text.toString() + "".trim()
                    val f1 = (view.findViewById(R.id.fromText1) as EditText)
                        .text.toString() + "".trim()
                    val f2 = (view.findViewById(R.id.fromText2) as EditText)
                        .text.toString() + "".trim()
                    val f3 = (view.findViewById(R.id.fromText3) as EditText)
                        .text.toString() + "".trim()
                    val f4 = (view.findViewById(R.id.fromText4) as EditText)
                        .text.toString() + "".trim()
                    val t0 = (view.findViewById(R.id.toText0) as EditText)
                        .text.toString() + "".trim()
                    val t1 = (view.findViewById(R.id.toText1) as EditText)
                        .text.toString() + "".trim()
                    val t2 = (view.findViewById(R.id.toText2) as EditText)
                        .text.toString() + "".trim()
                    val t3 = (view.findViewById(R.id.toText3) as EditText)
                        .text.toString() + "".trim()
                    val t4 = (view.findViewById(R.id.toText4) as EditText)
                        .text.toString() + "".trim()

                    val from = ArrayList<String>()
                    val to = ArrayList<String>()

                    if (f0.isNotEmpty() && t0.isNotEmpty()) {
                        from.add(f0)
                        to.add(t0)
                    }

                    if (f1.isNotEmpty() && t1.isNotEmpty()) {
                        from.add(f1)
                        to.add(t1)
                    }

                    if (f2.isNotEmpty() && t2.isNotEmpty()) {
                        from.add(f2)
                        to.add(t2)
                    }

                    if (f3.isNotEmpty() && t3.isNotEmpty()) {
                        from.add(f3)
                        to.add(t3)
                    }

                    if (f4.isNotEmpty() && t4.isNotEmpty()) {
                        from.add(f4)
                        to.add(t4)
                    }

                    listener!!.onInputEntered(from, to)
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
