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
import android.widget.ArrayAdapter
import android.widget.CheckedTextView
import android.widget.ListView
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class MultipleChoiceDialog : AlertDialog {

    fun interface MultipleChoiceDialogListener {
        fun onChoice(choices: IntArray)
    }

    private var checkList: BooleanArray? = null

    /** create a list choice dialog from android resource ids
     * @param items String ids
     */
    constructor(
        title: Int,
        items: IntArray,
        activity: FragmentActivity,
        listener: MultipleChoiceDialogListener?
    ) : super(activity) {
        val _items = Array(items.size) { i ->
            activity.getString(items[i])
        }

        commonCtor(activity.getString(title), _items, activity, listener)
    }

    /** create a list choice dialog from a String array
     * @param items Strings to choose from
     */
    constructor(
        title: String?,
        items: Array<String>,
        activity: FragmentActivity,
        listener: MultipleChoiceDialogListener?
    ) : super(activity) {
        commonCtor(title, items, activity, listener)
    }

    /** create a list choice dialog from generic objects array ( call toString on every object )
     * @param items
     */
    constructor(
        title: String?,
        items: Array<Any>,
        activity: FragmentActivity,
        listener: MultipleChoiceDialogListener?
    ) : super(activity) {
        val _items = Array(items.size) { i -> items[i].toString() }

        commonCtor(title, _items, activity, listener)
    }

    private fun commonCtor(
        title: String?,
        items: Array<String>,
        activity: FragmentActivity,
        listener: MultipleChoiceDialogListener?
    ) {
        val mList = ListView(activity)

        mList.adapter = ArrayAdapter<String>(
            activity,
            android.R.layout.simple_list_item_multiple_choice,
            items
        )

        checkList = BooleanArray(items.size)

        mList.setOnItemClickListener(object :
            AdapterView.OnItemClickListener {
            override fun onItemClick(
                parent: AdapterView<*>?,
                view: View?,
                position: Int,
                id: Long
            ) {
                val checkedTextView = view as CheckedTextView

                checkList!![position] = !checkedTextView.isChecked
                checkedTextView.isChecked = checkList!![position]
            }
        })

        setTitle(title)

        setIcon(R.drawable.ic_hex_check)
        setView(mList)

        setButton(
            DialogInterface.BUTTON_NEGATIVE,
            activity.getString(R.string.cancel_dialog),
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    dialog.dismiss()
                }
            }
        )
        setButton(
            DialogInterface.BUTTON_POSITIVE,
            activity.getString(R.string.choose),
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, which: Int) {
                    var count = 0

                    for (b in checkList!!)
                        if (b)
                            count++
                    val res = IntArray(count)
                    count = 0
                    for (i in checkList!!.indices)
                        if (checkList!![i])
                            res[count++] = i
                    listener!!.onChoice(res)
                    dialog.dismiss()
                }
            }
        )
    }
}
