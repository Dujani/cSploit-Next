package org.csploit.android

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.FileProvider
import org.csploit.android.core.PrivateFiles
import org.csploit.android.gui.BottomNav
import org.csploit.android.ui.compose.CSploitBrandHeader
import org.csploit.android.ui.compose.CSploitTheme
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.text.DateFormat
import java.util.Date
import java.util.Locale

/**
 * Informes guardados al exportar desde Herramientas con «Guardar
 * resultados» activo (filesDir/reports, archivos .txt), migrado a Kotlin +
 * Jetpack Compose. Conserva diseño 03, marca aprobada y funciones
 * reales: abrir (contenido), compartir (FileProvider) y borrar con
 * confirmación; sin informes de ejemplo. La barra inferior reutiliza
 * bottom_nav_ui + BottomNav (navegación y animación de escaneo
 * reales) vía AndroidView; por eso se mantiene AppCompatActivity,
 * para que app:srcCompat y el tema claro/oscuro inflen igual que
 * antes.
 */
class SavedReportsActivity : AppCompatActivity() {

    private var refreshTick by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dark = getSharedPreferences("THEME", 0)
            .getBoolean("isDark", true)
        setTheme(if (dark) R.style.DarkTheme else R.style.AppTheme)
        supportActionBar?.hide()
        setContent {
            CSploitTheme(dark = dark) {
                val reports = remember(refreshTick) { savedReports() }
                SavedReportsScreen(
                    reports = reports,
                    onOpen = { openReport(it) },
                    onShare = { shareReport(it) },
                    onDelete = { deleteReport(it) },
                    bottomNav = { SavedReportsBottomNav(this) }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshTick++
    }

    private fun savedReports(): List<File> {
        val files = File(filesDir, "reports").listFiles()
            ?: return emptyList()
        return files
            .filter { it.isFile && it.name.endsWith(".txt") }
            .sortedByDescending { it.lastModified() }
    }

    /** Contenido real del informe, o null (con aviso) si no se lee. */
    private fun openReport(report: File): String? {
        val content = readReport(report)
        if (content == null) {
            Toast.makeText(
                this, R.string.something_went_wrong, Toast.LENGTH_SHORT
            ).show()
        }
        return content
    }

    private fun readReport(report: File): String? {
        return try {
            BufferedReader(
                InputStreamReader(
                    FileInputStream(report), StandardCharsets.UTF_8
                )
            ).use { reader ->
                val content = StringBuilder()
                val buffer = CharArray(4096)
                // Tope de lectura para el diálogo; el fichero
                // completo se puede compartir tal cual.
                while (content.length < 65536) {
                    val read = reader.read(buffer)
                    if (read == -1) break
                    content.append(buffer, 0, read)
                }
                content.toString()
            }
        } catch (e: IOException) {
            null
        }
    }

    /** Comparte el fichero real con permiso de lectura temporal. */
    private fun shareReport(report: File) {
        try {
            val uri = FileProvider.getUriForFile(
                this, PrivateFiles.FILE_PROVIDER_AUTHORITY, report
            )
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, report.name)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(
                Intent.createChooser(
                    send, getString(R.string.ui_report_share)
                )
            )
        } catch (e: ActivityNotFoundException) {
            Toast.makeText(
                this, R.string.something_went_wrong, Toast.LENGTH_SHORT
            ).show()
        } catch (e: IllegalArgumentException) {
            Toast.makeText(
                this, R.string.something_went_wrong, Toast.LENGTH_SHORT
            ).show()
        }
    }

    private fun deleteReport(report: File) {
        if (!report.delete()) {
            Toast.makeText(
                this, R.string.something_went_wrong, Toast.LENGTH_SHORT
            ).show()
        }
        refreshTick++
    }
}

private fun formatSize(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L ->
        String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))
}

/** Barra inferior real del diseño 03, sin reimplementarla. */
@Composable
private fun SavedReportsBottomNav(activity: Activity) {
    AndroidView(
        factory = { context ->
            LayoutInflater.from(context)
                .inflate(R.layout.bottom_nav_ui, null, false)
                .also { root ->
                    BottomNav.setup(
                        activity, root, BottomNav.SETTINGS, null
                    )
                }
        },
        modifier = Modifier.fillMaxWidth()
    )
}

@Composable
private fun SavedReportsScreen(
    reports: List<File>,
    onOpen: (File) -> String?,
    onShare: (File) -> Unit,
    onDelete: (File) -> Unit,
    bottomNav: @Composable () -> Unit
) {
    var opened by remember { mutableStateOf<Pair<File, String>?>(null) }
    var deleteCandidate by remember { mutableStateOf<File?>(null) }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background
    ) {
        Column(modifier = Modifier.fillMaxSize()) {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentPadding = PaddingValues(
                    start = 16.dp, top = 14.dp,
                    end = 16.dp, bottom = 16.dp
                )
            ) {
                item {
                    CSploitBrandHeader()
                    Spacer(Modifier.height(16.dp))
                    Text(
                        text = stringResource(R.string.ui_saved_reports),
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 24.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = if (reports.isEmpty()) {
                            stringResource(R.string.ui_saved_reports_desc)
                        } else {
                            stringResource(
                                R.string.ui_saved_reports_count,
                                reports.size
                            )
                        },
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 13.sp
                    )
                    Spacer(Modifier.height(20.dp))
                }
                if (reports.isEmpty()) {
                    item {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(18.dp))
                                .background(
                                    MaterialTheme.colorScheme.surface
                                )
                                .border(
                                    1.dp,
                                    MaterialTheme.colorScheme.outline,
                                    RoundedCornerShape(18.dp)
                                )
                                .padding(20.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = stringResource(
                                    R.string.ui_no_saved_reports
                                ),
                                color = MaterialTheme.colorScheme
                                    .onSurfaceVariant,
                                fontSize = 13.sp,
                                textAlign = TextAlign.Center
                            )
                        }
                    }
                } else {
                    items(reports, key = { it.absolutePath }) { report ->
                        SavedReportCard(
                            report = report,
                            onOpen = {
                                onOpen(report)?.let { content ->
                                    opened = report to content
                                }
                            },
                            onShare = { onShare(report) },
                            onDelete = { deleteCandidate = report },
                            modifier = Modifier.padding(bottom = 10.dp)
                        )
                    }
                }
            }
            bottomNav()
        }
    }

    opened?.let { (report, content) ->
        AlertDialog(
            onDismissRequest = { opened = null },
            title = { Text(report.name) },
            text = {
                SelectionContainer {
                    Text(
                        text = content,
                        modifier = Modifier
                            .heightIn(max = 420.dp)
                            .verticalScroll(rememberScrollState())
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { opened = null }) {
                    Text(stringResource(R.string.ui_close))
                }
            }
        )
    }

    deleteCandidate?.let { report ->
        AlertDialog(
            onDismissRequest = { deleteCandidate = null },
            title = { Text(report.name) },
            text = {
                Text(stringResource(R.string.ui_report_delete_confirm))
            },
            confirmButton = {
                TextButton(onClick = {
                    deleteCandidate = null
                    onDelete(report)
                }) { Text(stringResource(R.string.delete)) }
            },
            dismissButton = {
                TextButton(onClick = { deleteCandidate = null }) {
                    Text(stringResource(R.string.cancel))
                }
            }
        )
    }
}

@Composable
private fun SavedReportCard(
    report: File,
    onOpen: () -> Unit,
    onShare: () -> Unit,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier
) {
    val whenText = DateFormat.getDateTimeInstance(
        DateFormat.MEDIUM, DateFormat.SHORT
    ).format(Date(report.lastModified()))

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(MaterialTheme.colorScheme.surface)
            .border(
                1.dp,
                MaterialTheme.colorScheme.outline,
                RoundedCornerShape(18.dp)
            )
            .padding(14.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Image(
                painter = painterResource(R.drawable.ic_hex_save),
                contentDescription = null,
                modifier = Modifier
                    .size(40.dp)
                    .padding(2.dp)
            )
            Spacer(Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = report.name,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "$whenText · ${formatSize(report.length())}",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            ReportActionButton(
                text = stringResource(R.string.ui_report_open),
                color = colorResource(R.color.md_secondary_dark),
                onClick = onOpen,
                modifier = Modifier.weight(1f)
            )
            ReportActionButton(
                text = stringResource(R.string.ui_report_share),
                color = colorResource(R.color.md_secondary_dark),
                onClick = onShare,
                modifier = Modifier.weight(1f)
            )
            ReportActionButton(
                text = stringResource(R.string.delete),
                color = colorResource(R.color.md_warning),
                onClick = onDelete,
                modifier = Modifier.weight(1f)
            )
        }
    }
}

/** Botón contorneado del diseño 03 (bg_button_outline_ui: 48dp, 14dp). */
@Composable
private fun ReportActionButton(
    text: String,
    color: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .height(48.dp)
            .clip(RoundedCornerShape(14.dp))
            .border(
                1.dp,
                MaterialTheme.colorScheme.outline,
                RoundedCornerShape(14.dp)
            )
            .clickable(role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = color,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold
        )
    }
}
