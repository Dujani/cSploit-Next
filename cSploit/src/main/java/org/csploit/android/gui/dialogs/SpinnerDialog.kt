package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import androidx.appcompat.app.AlertDialog
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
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

    private var mSelected: Int by mutableIntStateOf(default_index)
    private var expanded by mutableStateOf(false)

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
        setTitle(title)

        setIcon(R.drawable.ic_hex_tools)
        setView(DialogMessages.composeView(activity) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 24.dp, vertical = 8.dp)
            ) {
                if (!message.isNullOrEmpty())
                    Text(
                        message,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(bottom = 8.dp)
                    )
                Box(modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = { expanded = true },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            if (items.isEmpty()) ""
                            else items[mSelected.coerceIn(items.indices)]
                        )
                    }
                    DropdownMenu(
                        expanded = expanded,
                        onDismissRequest = { expanded = false }
                    ) {
                        for (i in items.indices) {
                            DropdownMenuItem(
                                text = { Text(items[i]) },
                                onClick = {
                                    mSelected = i
                                    expanded = false
                                }
                            )
                        }
                    }
                }
            }
        })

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
