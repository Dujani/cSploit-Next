package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.csploit.android.R
import java.util.ArrayList

class CustomFilterDialog(
    title: String?,
    activity: AppCompatActivity,
    listener: CustomFilterDialogListener?
) : AlertDialog(activity) {

    fun interface CustomFilterDialogListener {
        fun onInputEntered(from: ArrayList<String>, to: ArrayList<String>)
    }

    private val fromTexts = mutableStateListOf("", "", "", "", "")
    private val toTexts = mutableStateListOf("", "", "", "", "")

    init {
        setTitle(title)

        setIcon(R.drawable.ic_hex_filter)
        setView(DialogMessages.composeView(activity) {
            val maxHeight =
                (LocalConfiguration.current.screenHeightDp * 0.7f).dp
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = maxHeight)
                    .verticalScroll(rememberScrollState())
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    stringResource(R.string.filter_desc),
                    style = MaterialTheme.typography.bodySmall
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        stringResource(R.string.from).uppercase(),
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        stringResource(R.string.to).uppercase(),
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f)
                    )
                }
                for (i in 0 until 5) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = fromTexts[i],
                            onValueChange = { fromTexts[i] = it },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = toTexts[i],
                            onValueChange = { toTexts[i] = it },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        })

        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    val from = ArrayList<String>()
                    val to = ArrayList<String>()

                    for (i in 0 until 5) {
                        if (fromTexts[i].isNotEmpty() &&
                            toTexts[i].isNotEmpty()
                        ) {
                            from.add(fromTexts[i])
                            to.add(toTexts[i])
                        }
                    }

                    listener!!.onInputEntered(from, to)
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
