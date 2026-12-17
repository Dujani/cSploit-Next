package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import androidx.appcompat.app.AlertDialog
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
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

        setView(DialogMessages.composeView(activity) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(10.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                for (i in choices.indices) {
                    Button(
                        onClick = {
                            this@ChoiceDialog.dismiss()
                            listener!!.onChoice(i)
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(choices[i])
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
    }
}
