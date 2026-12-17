package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class ErrorDialog(
    title: String?,
    message: CharSequence?,
    activity: FragmentActivity
) : AlertDialog(activity) {
    init {
        setTitle(title)

        setIcon(R.drawable.ic_hex_warning)
        // Desplazable y acotado: el botón Ok siempre visible.
        setView(DialogMessages.scrollable(activity, message))
        setCancelable(false)
        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    dialog.dismiss()
                }
            }
        )
    }
}
