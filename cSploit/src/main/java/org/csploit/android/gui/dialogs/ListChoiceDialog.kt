package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import androidx.appcompat.app.AlertDialog
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class ListChoiceDialog : AlertDialog {

    /** create a list choice dialog from android resource ids
     * @param items String ids
     */
    constructor(
        title: Int?,
        items: Array<Int?>,
        activity: FragmentActivity,
        listener: ChoiceDialog.ChoiceDialogListener?
    ) : super(activity) {
        val _items = Array(items.size) { i ->
            activity.getString(items[i]!!)
        }

        setTitle(activity.getString(title!!))

        setIcon(R.drawable.ic_hex_tools)
        setChoiceList(activity, _items, listener)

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

    /** create a list choice dialog from a String array
     * @param items Strings to choose from
     */
    constructor(
        title: String?,
        items: Array<String>,
        activity: FragmentActivity,
        listener: ChoiceDialog.ChoiceDialogListener?
    ) : super(activity) {
        setTitle(title)
        setChoiceList(activity, items, listener)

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

    /** create a list choice dialog from generic objects array ( call toString on every object )
     * @param items array containing objects to choices from
     */
    constructor(
        title: String?,
        items: Array<Any>,
        activity: FragmentActivity,
        listener: ChoiceDialog.ChoiceDialogListener?
    ) : super(activity) {
        val _items = Array(items.size) { i -> items[i].toString() }

        setTitle(title)
        setChoiceList(activity, _items, listener)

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

    private fun setChoiceList(
        activity: FragmentActivity,
        items: Array<String>,
        listener: ChoiceDialog.ChoiceDialogListener?
    ) {
        setView(DialogMessages.composeView(activity) {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 420.dp)
            ) {
                itemsIndexed(items) { position, item ->
                    Text(
                        item,
                        style = MaterialTheme.typography.bodyLarge,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                listener!!.onChoice(position)
                                this@ListChoiceDialog.dismiss()
                            }
                            .padding(horizontal = 24.dp, vertical = 14.dp)
                    )
                }
            }
        })
    }
}
