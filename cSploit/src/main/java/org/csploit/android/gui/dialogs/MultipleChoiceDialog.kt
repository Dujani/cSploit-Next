package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import androidx.appcompat.app.AlertDialog
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class MultipleChoiceDialog : AlertDialog {

    fun interface MultipleChoiceDialogListener {
        fun onChoice(choices: IntArray)
    }

    private var checkList: BooleanArray? = null
    private var checkTick by mutableIntStateOf(0)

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
        checkList = BooleanArray(items.size)

        setTitle(title)

        setIcon(R.drawable.ic_hex_check)
        setView(DialogMessages.composeView(activity) {
            // Leer el tick hace que la lista se redibuje al marcar.
            @Suppress("UNUSED_EXPRESSION")
            checkTick
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 420.dp)
            ) {
                itemsIndexed(items) { position, item ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                checkList!![position] =
                                    !checkList!![position]
                                checkTick++
                            }
                            .padding(horizontal = 16.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(
                            checked = checkList!![position],
                            onCheckedChange = { checked ->
                                checkList!![position] = checked
                                checkTick++
                            }
                        )
                        Text(
                            item,
                            style = MaterialTheme.typography.bodyLarge,
                            modifier = Modifier.padding(start = 8.dp)
                        )
                    }
                }
            }
        })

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
