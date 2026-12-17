package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import androidx.appcompat.app.AlertDialog
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class WifiCrackDialog(
    title: String?,
    message: String?,
    activity: FragmentActivity,
    wifiCrackDialogListener: WifiCrackDialogListener?
) : AlertDialog(activity) {

    private var keyText by mutableStateOf("")

    interface WifiCrackDialogListener {
        fun onManualConnect(key: String)

        fun onCrack()
    }

    init {
        setTitle(title)

        setIcon(R.drawable.ic_hex_lock)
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
                OutlinedTextField(
                    value = keyText,
                    onValueChange = { keyText = it },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
            }
        })

        val listener = wifiCrackDialogListener

        setButton(
            DialogInterface.BUTTON_POSITIVE,
            activity.getString(R.string.connect),
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    if (listener != null)
                        listener.onManualConnect(keyText + "")
                }
            }
        )

        setButton(
            DialogInterface.BUTTON_NEUTRAL,
            activity.getString(R.string.crack),
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    if (listener != null)
                        listener.onCrack()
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
