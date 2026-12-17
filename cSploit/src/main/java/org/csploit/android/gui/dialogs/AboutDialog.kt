package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import androidx.appcompat.app.AlertDialog
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import org.csploit.android.BuildConfig
import org.csploit.android.R
import org.csploit.android.core.System
import java.text.DateFormat

class AboutDialog(activity: FragmentActivity) : AlertDialog(activity) {
    init {
        setTitle(
            activity.getString(R.string.about_csploit_v_) +
                System.getAppVersionName()
        )
        setIcon(R.drawable.ic_csploit_logo)
        setView(DialogMessages.composeView(activity) {
            val maxHeight =
                (LocalConfiguration.current.screenHeightDp * 0.7f).dp
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = maxHeight)
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp)
            ) {
                SelectionContainer {
                    Column {
                        Text(
                            stringResource(R.string.csploit_catchphrase),
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Text(
                            stringResource(R.string.csploit_copyleft),
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text(
                            stringResource(R.string.csploit_url),
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            stringResource(R.string.disclaimer),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(top = 12.dp)
                        )
                        Text(
                            stringResource(R.string.csploit_disclaimer),
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text(
                            stringResource(R.string.license),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(top = 12.dp)
                        )
                        Text(
                            stringResource(R.string.gpl_license),
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text(
                            stringResource(R.string.buildinfo),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(top = 12.dp)
                        )
                        Text(
                            "Built by " + BuildConfig.BUILD_NAME +
                                " on " + DateFormat
                                .getDateTimeInstance()
                                .format(BuildConfig.BUILD_TIME),
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }
        })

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
