package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import android.text.Html
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R

class FatalDialog(
    title: String?,
    message: String?,
    html: Boolean,
    activity: FragmentActivity
) : AlertDialog(activity) {

    constructor(
        title: String?,
        message: String?,
        activity: FragmentActivity
    ) : this(title, message, false, activity)

    init {
        setTitle(title)

        setIcon(R.drawable.ic_hex_warning)

        // Compose puro en ambos casos; el HTML se muestra como
        // texto (seleccionable), sin enlaces pulsables.
        setView(DialogMessages.composeView(activity) {
            DialogMessages.MessageText(
                if (!html) message
                else Html.fromHtml(message!!).toString()
            )
        })

        setCancelable(false)
        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    activity.finish()
                }
            }
        )
    }
}
