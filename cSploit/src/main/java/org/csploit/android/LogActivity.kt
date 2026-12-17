package org.csploit.android

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import org.csploit.android.core.AppLog
import org.csploit.android.core.PrivateFiles
import org.csploit.android.ui.compose.CSploitBrandHeader
import org.csploit.android.ui.compose.CSploitTheme
import java.io.File
import java.util.Locale

/**
 * Registro persistente migrado a Kotlin + Jetpack Compose.
 * Conserva diseno 03, marca aprobada y funciones reales de AppLog:
 * actualizar, compartir, exportar y borrar con confirmacion.
 */
class LogActivity : ComponentActivity() {

    private var refreshTick by mutableIntStateOf(0)

    private val exportLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        val export = AppLog.exportFile()
        if (export == null) {
            AppLog.error("Registro: exportar sin fichero")
            return@registerForActivityResult
        }
        try {
            contentResolver.openOutputStream(uri)?.use { out ->
                export.inputStream().use { input -> input.copyTo(out) }
            } ?: throw IllegalStateException("Sin flujo de salida")
            AppLog.result(
                "Registro exportado a $uri (${formatBytes(export.length())})"
            )
            Toast.makeText(
                this, R.string.ui_app_log_exported, Toast.LENGTH_SHORT
            ).show()
        } catch (e: Exception) {
            AppLog.error("Registro: exportar fallo", e)
            Toast.makeText(
                this, R.string.ui_app_log_failed, Toast.LENGTH_SHORT
            ).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dark = getSharedPreferences("THEME", 0)
            .getBoolean("isDark", true)
        AppLog.navigation("Registro abierto")
        setContent {
            CSploitTheme(dark = dark) {
                LogScreen(
                    refreshTick = refreshTick,
                    onBack = {
                        AppLog.button("Registro: atras")
                        finish()
                    },
                    onRefresh = {
                        AppLog.button("Registro: Actualizar")
                        refreshTick++
                    },
                    onShare = {
                        AppLog.button("Registro: Compartir")
                        share()
                    },
                    onExport = {
                        AppLog.button("Registro: Exportar")
                        export()
                    },
                    onClear = {
                        AppLog.button("Registro: Borrar")
                        AppLog.clear()
                        refreshTick++
                    }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshTick++
    }

    private fun share() {
        val export: File? = AppLog.exportFile()
        if (export == null) {
            Toast.makeText(
                this, R.string.ui_app_log_failed, Toast.LENGTH_SHORT
            ).show()
            AppLog.error("Registro: no se pudo crear el fichero para compartir")
            return
        }
        try {
            val uri = FileProvider.getUriForFile(
                this, PrivateFiles.FILE_PROVIDER_AUTHORITY, export
            )
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, getString(R.string.ui_app_log))
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(
                Intent.createChooser(
                    send, getString(R.string.ui_app_log_share)
                )
            )
            AppLog.result(
                "Registro compartido (${formatBytes(export.length())})"
            )
        } catch (e: Exception) {
            AppLog.error("Registro: compartir fallo", e)
            Toast.makeText(
                this, R.string.ui_app_log_failed, Toast.LENGTH_SHORT
            ).show()
        }
    }

    private fun export() {
        try {
            exportLauncher.launch("csploit-registro.txt")
        } catch (e: Exception) {
            AppLog.error("Registro: exportar sin selector disponible", e)
            Toast.makeText(
                this, R.string.ui_app_log_failed, Toast.LENGTH_SHORT
            ).show()
        }
    }

    companion object {
        private const val SHOW_MAX_CHARS = 200_000

        internal fun formatBytes(bytes: Long): String = when {
            bytes < 1024 -> "$bytes B"
            bytes < 1024 * 1024 ->
                String.format(Locale.US, "%.1f KiB", bytes / 1024.0)
            else -> String.format(Locale.US, "%.2f MiB", bytes / 1048576.0)
        }

        internal fun tail(maxChars: Int = SHOW_MAX_CHARS): String =
            AppLog.readTail(maxChars)
    }
}

@Composable
private fun LogScreen(
    refreshTick: Int,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
    onShare: () -> Unit,
    onExport: () -> Unit,
    onClear: () -> Unit
) {
    var confirmClear by remember { mutableStateOf(false) }
    val text = remember(refreshTick) { LogActivity.tail() }
    val subtitle = stringResource(
        R.string.ui_app_log_size,
        LogActivity.formatBytes(AppLog.totalBytes())
    )
    val scroll = rememberScrollState()
    LaunchedEffect(text) { scroll.scrollTo(scroll.maxValue) }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(start = 16.dp, top = 14.dp, end = 16.dp, bottom = 16.dp)
        ) {
            CSploitBrandHeader()
            Spacer(Modifier.height(10.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Image(
                    painter = painterResource(R.drawable.ic_hex_back),
                    contentDescription = stringResource(R.string.ui_close),
                    modifier = Modifier
                        .size(40.dp)
                        .padding(2.dp)
                        .clickable(onClick = onBack)
                )
                Spacer(Modifier.width(14.dp))
                Image(
                    painter = painterResource(R.drawable.ic_hex_terminal),
                    contentDescription = null,
                    modifier = Modifier.size(40.dp)
                )
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.ui_app_log),
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = subtitle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 13.sp
                    )
                }
            }
            Spacer(Modifier.height(14.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(onClick = onRefresh, modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.ui_app_log_refresh))
                }
                Button(onClick = onShare, modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.ui_app_log_share))
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(onClick = onExport, modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.ui_app_log_export))
                }
                Button(
                    onClick = { confirmClear = true },
                    modifier = Modifier.weight(1f)
                ) {
                    Text(stringResource(R.string.ui_app_log_clear))
                }
            }
            Spacer(Modifier.height(12.dp))
            SelectionContainer(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .background(MaterialTheme.colorScheme.surface)
                    .verticalScroll(scroll)
                    .padding(10.dp)
            ) {
                Text(
                    text = text.ifEmpty {
                        stringResource(R.string.ui_app_log_empty)
                    },
                    color = MaterialTheme.colorScheme.primary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp
                )
            }
        }
    }

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text(stringResource(R.string.ui_app_log_clear)) },
            text = { Text(stringResource(R.string.ui_app_log_clear_msg)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmClear = false
                    onClear()
                }) { Text(stringResource(R.string.yes)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmClear = false }) {
                    Text(stringResource(R.string.cancel))
                }
            }
        )
    }
}
