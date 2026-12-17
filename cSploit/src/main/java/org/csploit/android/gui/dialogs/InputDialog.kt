package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import androidx.appcompat.app.AlertDialog
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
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

    private var inputText by mutableStateOf(text ?: "")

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
        setTitle(title)

        setIcon(R.drawable.ic_hex_edit)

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
                    value = inputText,
                    onValueChange = { inputText = it },
                    enabled = editable,
                    visualTransformation = if (password)
                        PasswordVisualTransformation()
                    else
                        VisualTransformation.None,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 200.dp)
                )
            }
        })

        val listener = inputDialogListener
        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    if (listener != null)
                        listener.onInputEntered(inputText + "")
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
