package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class ConfirmDialog(
    title: String?,
    message: CharSequence?,
    activity: FragmentActivity,
    confirmDialogListener: ConfirmDialogListener?
) : AlertDialog(activity) {

    interface ConfirmDialogListener {
        fun onConfirm()

        fun onCancel()
    }

    init {
        setTitle(title)

        setIcon(R.drawable.ic_hex_check)
        // Desplazable y acotado: con listas largas de actualizaciones
        // setMessage dejaba SI/NO fuera de pantalla/sin responder.
        setView(DialogMessages.scrollable(activity, message))

        val listener = confirmDialogListener

        setButton(
            DialogInterface.BUTTON_POSITIVE,
            activity.getString(R.string.yes),
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    dialog.dismiss()
                    listener!!.onConfirm()
                }
            }
        )

        setButton(
            DialogInterface.BUTTON_NEGATIVE,
            activity.getString(R.string.no),
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    dialog.dismiss()
                    listener!!.onCancel()
                }
            }
        )
    }
}
