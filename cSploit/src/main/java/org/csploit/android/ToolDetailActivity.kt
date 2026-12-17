package org.csploit.android

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.core.AppLog
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Plugin
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.net.Target
import org.csploit.android.tools.Raw
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.ui.compose.CfgBrandTopBar
import org.csploit.android.ui.compose.CfgDesignBg
import org.csploit.android.ui.compose.CfgDesignBorder
import org.csploit.android.ui.compose.CfgDesignCard
import org.csploit.android.ui.compose.CfgDesignChip
import org.csploit.android.ui.compose.CfgDesignMuted
import org.csploit.android.ui.compose.CfgDesignOutlineButton
import org.csploit.android.ui.compose.CfgLiveLog
import org.csploit.android.ui.compose.CfgPhosphor
import org.csploit.android.ui.compose.CfgPhosphorButton
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Pantalla detallada diseño 03/04 para cada herramienta de
 * Herramientas que no abre directamente su módulo (herramientas
 * del core no listas, internas, sin core o módulos bloqueados
 * por root/objetivo): mismo diseño que el escáner de puertos,
 * proceso de comprobación en vivo con registro, tabla
 * Campo|Detalle, resultado detallado y botón con la acción real
 * que ejecuta o desbloquea (abrir módulo, Actualizaciones,
 * Ajustes, ejecutar comprobación en el daemon, abrir web).
 * Ninguna tarjeta queda muerta ni en un diálogo pelado.
 *
 * Migrada a Compose puro (setContent): el registro en vivo es
 * estado Compose con el mismo formato [HH:mm:ss] y tope de
 * líneas que gui/LiveLog.
 */
class ToolDetailActivity : AppCompatActivity() {

    private val logLines = mutableStateListOf<String>()
    private var status by mutableStateOf("")
    private var progressValue by mutableIntStateOf(0)
    private var progressVisible by mutableStateOf(false)
    private var progressIndeterminate by mutableStateOf(false)
    private var lastCheck by mutableStateOf("Comprobando estado…")
    private var statState by mutableStateOf("—")
    private var statPrivilege by mutableStateOf("—")
    private var statComponent by mutableStateOf("—")
    private var statTarget by mutableStateOf("—")
    private var detailTable by mutableStateOf("")
    private var footerText by mutableStateOf("Comprobando estado…")
    private var mName: String = ""
    private var mBusy: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        val dark = getSharedPreferences("THEME", 0)
            .getBoolean("isDark", true)
        setTheme(if (dark) R.style.DarkTheme else R.style.AppTheme)
        super.onCreate(savedInstanceState)
        supportActionBar?.hide()

        mName = text(intent, EXTRA_NAME, "Herramienta")
        title = mName
        setContent {
            CSploitTheme(dark = dark) {
                ToolDetailScreen()
            }
        }
        runChecks(false)
    }

    private fun text(intent: Intent, key: String, fallback: String): String {
        val value: String? = intent.getStringExtra(key)
        return if (value.isNullOrEmpty()) fallback else value
    }

    /** Línea de registro con hora, seguro desde cualquier hilo. */
    private fun log(message: String?) {
        if (message == null)
            return
        val stamp = SimpleDateFormat("HH:mm:ss", Locale.ROOT)
            .format(Date())
        runOnUiThread {
            if (logLines.size >= 300) {
                val keep = logLines.drop(logLines.size / 2)
                logLines.clear()
                logLines.addAll(keep)
            }
            logLines.add("[" + stamp + "] " + message)
        }
    }

    // ------------------------------------------------------------------
    // Pantalla Compose (diseno 04: negro / verde fosforescente)
    // ------------------------------------------------------------------

    @Composable
    private fun ToolDetailScreen() {
        val iconRes = intent.getIntExtra(EXTRA_ICON, 0)
        val description = text(intent, EXTRA_DESCRIPTION, "")
        val state = text(intent, EXTRA_STATE, "")
        val version: String? = intent.getStringExtra(EXTRA_VERSION)
        // Sin versión registrada no se inventa ninguna: se
        // muestra el estado real en su lugar.
        val versionText = if (version.isNullOrEmpty()) state
        else "v" + version
        val actionLabel = text(
            intent, EXTRA_ACTION_LABEL, "Comprobar de nuevo"
        )
        val altClass: String? = intent.getStringExtra(EXTRA_ALT_PLUGIN_CLASS)
        val secondaryLabel = if (altClass != null)
            text(intent, EXTRA_ALT_LABEL, "Alternativa sin root")
        else
            "Comprobar de nuevo"

        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(CfgDesignBg)
        ) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(start = 20.dp, top = 14.dp, end = 20.dp, bottom = 20.dp)
            ) {
                CfgBrandTopBar(onBack = { onBackPressed() })

                // Héroe: icono, nombre, versión, descripción, chip.
                Spacer(modifier = Modifier.height(18.dp))
                CfgDesignCard {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(4.dp)
                    ) {
                        Box(
                            contentAlignment = Alignment.Center,
                            modifier = Modifier
                                .size(84.dp)
                                .clip(RoundedCornerShape(24.dp))
                                .background(
                                    MaterialTheme.colorScheme
                                        .primaryContainer
                                )
                        ) {
                            Image(
                                painter = painterResource(
                                    if (iconRes != 0) iconRes
                                    else R.drawable.ic_hex_plugin
                                ),
                                contentDescription = null,
                                modifier = Modifier.size(52.dp),
                                contentScale = ContentScale.Fit
                            )
                        }
                        Text(
                            mName,
                            color = MaterialTheme.colorScheme.onSurface,
                            fontSize = 22.sp,
                            fontWeight = FontWeight.Bold,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 12.dp)
                        )
                        Text(
                            versionText,
                            color = CfgPhosphor,
                            fontSize = 17.sp,
                            fontWeight = FontWeight.Bold,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 2.dp)
                        )
                        Text(
                            description,
                            color = CfgDesignMuted,
                            fontSize = 13.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 6.dp)
                        )
                        CfgDesignChip(
                            text = state,
                            highlighted = true,
                            modifier = Modifier.padding(top = 10.dp)
                        )
                        Text(
                            lastCheck,
                            color = CfgDesignMuted,
                            fontSize = 12.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 8.dp)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))
                Row(modifier = Modifier.fillMaxWidth()) {
                    StatCard("Estado", statState, Modifier.weight(1f))
                    Spacer(modifier = Modifier.width(10.dp))
                    StatCard(
                        "Privilegio", statPrivilege, Modifier.weight(1f)
                    )
                }
                Spacer(modifier = Modifier.height(12.dp))
                Row(modifier = Modifier.fillMaxWidth()) {
                    StatCard(
                        "Componente", statComponent, Modifier.weight(1f)
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    StatCard("Objetivo", statTarget, Modifier.weight(1f))
                }

                Spacer(modifier = Modifier.height(12.dp))
                CfgDesignCard {
                    Row(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            "CAMPO",
                            color = CfgDesignMuted,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.weight(1f)
                        )
                        Text(
                            "DETALLE",
                            color = CfgDesignMuted,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        detailTable,
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.padding(top = 8.dp)
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))
                CfgDesignCard {
                    Text(
                        "Proceso",
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        status,
                        color = CfgDesignMuted,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(top = 6.dp)
                    )
                    if (progressVisible) {
                        if (progressIndeterminate) {
                            LinearProgressIndicator(
                                color = CfgPhosphor,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 10.dp)
                            )
                        } else {
                            LinearProgressIndicator(
                                progress = { progressValue / 100f },
                                color = CfgPhosphor,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 10.dp)
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))
                CfgLiveLog(logLines)
                Spacer(modifier = Modifier.height(12.dp))
            }

            // Acciones fijas abajo, como el layout original.
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 20.dp, end = 20.dp, bottom = 16.dp)
            ) {
                Text(
                    "Acciones",
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(bottom = 8.dp)
                )
                CfgPhosphorButton(
                    text = actionLabel,
                    modifier = Modifier.fillMaxWidth()
                ) { runPrimaryAction() }
                Spacer(modifier = Modifier.height(8.dp))
                CfgDesignOutlineButton(
                    text = secondaryLabel,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    if (altClass != null)
                        openPlugin(altClass)
                    else
                        runChecks(true)
                }
                Spacer(modifier = Modifier.height(12.dp))
                CfgDesignCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Image(
                            painter = painterResource(
                                R.drawable.ic_hex_shield
                            ),
                            contentDescription = null,
                            modifier = Modifier.size(28.dp),
                            contentScale = ContentScale.Fit
                        )
                        Text(
                            footerText,
                            color = CfgDesignMuted,
                            fontSize = 13.sp,
                            modifier = Modifier.padding(start = 10.dp)
                        )
                    }
                }
            }
        }
    }

    @Composable
    private fun StatCard(label: String, value: String, modifier: Modifier) {
        Box(modifier = modifier) {
            CfgDesignCard {
                Text(label, color = CfgDesignMuted, fontSize = 12.sp)
                Text(
                    value,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(top = 3.dp)
                )
            }
        }
    }

    // ------------------------------------------------------------------
    // Comprobación y acciones (misma lógica real que antes)
    // ------------------------------------------------------------------

    /**
     * Proceso de comprobación en vivo: objetivo, componente,
     * privilegio y módulo, con cada resultado en el registro y
     * en la tabla. Datos reales leídos ahora, no de la tarjeta.
     */
    private fun runChecks(again: Boolean) {
        if (mBusy)
            return
        mBusy = true
        progressVisible = true
        progressIndeterminate = false
        progressValue = 10
        status = "Comprobando " + mName + "…"
        if (again)
            log("Nueva comprobación pedida por el usuario.")
        Thread({
            val intent: Intent = this@ToolDetailActivity.intent
            val target: Target? = System.getCurrentTarget()
            val targetText = if (target == null)
                "sin objetivo seleccionado"
            else
                target.getCommandLineRepresentation() +
                    " (" + target.getType() + ")"
            val installed = intent.getBooleanExtra(
                EXTRA_INSTALLED, false
            )
            val component: String? = intent.getStringExtra(
                EXTRA_COMPONENT
            )
            val requiresRoot = intent.getBooleanExtra(
                EXTRA_REQUIRES_ROOT, false
            )
            val root = PrivilegeProvider.isRootActive()
            val shizuku = PrivilegeProvider.isShizukuActive()
            val pluginClass: String? = intent.getStringExtra(
                EXTRA_PLUGIN_CLASS
            )
            val plugin: Plugin? = if (pluginClass == null) null
            else findPlugin(pluginClass)

            runOnUiThread { progressValue = 55 }
            log("Objetivo: " + targetText)
            log(
                if (component == null)
                    "Componente del core: no aplica."
                else
                    "Componente «" + component + "»: " +
                        (if (installed) "instalado."
                        else "no instalado (ve a Actualizaciones).")
            )
            log(
                "Privilegio: " + (if (root)
                    "root/daemon activo."
                else if (shizuku)
                    "Shizuku (shell), sin red cruda."
                else
                    "normal, sin root.") +
                    (if (requiresRoot)
                        " Esta herramienta requiere root."
                    else
                        " No requiere root.")
            )
            if (pluginClass != null)
                log(
                    "Módulo " + pluginClass + ": " +
                        (if (plugin == null)
                            "no disponible para este objetivo."
                        else
                            "disponible.")
                )
            val table = StringBuilder()
            table.append("Objetivo      ").append(targetText)
            table.append("\nComponente    ")
                .append(
                    if (component == null) "—"
                    else component + (if (installed)
                        " · instalado"
                    else
                        " · no instalado")
                )
            table.append("\nRoot/daemon   ")
                .append(if (root) "activo" else "no activo")
                .append(if (requiresRoot) " · requerido" else "")
            table.append("\nShizuku       ")
                .append(if (shizuku) "activo (shell)" else "no activo")
            table.append("\nMódulo        ")
                .append(
                    if (pluginClass == null) "—"
                    else pluginClass + (if (plugin == null)
                        " · no disponible"
                    else
                        " · disponible")
                )
            val reason = text(intent, EXTRA_REASON, "")
            val note = text(intent, EXTRA_NOTE, "")
            runOnUiThread {
                mBusy = false
                progressValue = 100
                progressVisible = false
                val checkedAt = SimpleDateFormat(
                    "HH:mm", Locale.ROOT
                ).format(Date())
                lastCheck = "Última comprobación: hoy, " + checkedAt
                statTarget = targetText
                val state = text(intent, EXTRA_STATE, "")
                footerText = if (state.contains("Lista"))
                    "Sistema listo · " + state.replace("● ", "")
                else
                    "Acción necesaria · " + state.replace("● ", "")
                detailTable = table.toString()
                statState = text(intent, EXTRA_STATE, "—")
                statPrivilege = if (root) "Root/daemon"
                else if (shizuku) "Shizuku"
                else "Normal"
                statComponent = if (component == null) "—"
                else component + (if (installed)
                    " · instalado"
                else
                    " · no instalado")
                val statusText = StringBuilder(reason)
                if (note.isNotEmpty()) {
                    if (statusText.isNotEmpty())
                        statusText.append("\n\n")
                    statusText.append(note)
                }
                status = statusText.toString()
                log("Resultado: " + reason)
            }
        }, "tool-detail-check").start()
    }

    private fun findPlugin(className: String): Plugin? {
        try {
            val plugins = System.getPlugins() ?: return null
            for (plugin in plugins) {
                if (plugin.javaClass.simpleName.equals(className))
                    return plugin
            }
        } catch (e: Exception) {
            AppLog.error("Buscando módulo " + className, e)
        }
        return null
    }

    private fun openPlugin(className: String?) {
        val plugin: Plugin? =
            if (className == null) null else findPlugin(className)
        if (plugin == null) {
            val msg = "El módulo " + className + " no está " +
                "disponible para este objetivo."
            log(msg)
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            return
        }
        if (!System.checkNetworking(this))
            return
        System.setCurrentPlugin(plugin)
        log("Abriendo módulo " + className + "…")
        startActivity(Intent(this, plugin.javaClass))
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    private fun runPrimaryAction() {
        val intent: Intent = this@ToolDetailActivity.intent
        val action = text(intent, EXTRA_ACTION, "recheck")
        when (action) {
            "plugin" -> openPlugin(
                intent.getStringExtra(EXTRA_PLUGIN_CLASS)
            )
            "updates" -> {
                log(
                    "Abriendo Actualizaciones para instalar " +
                        "el componente…"
                )
                startActivity(
                    Intent(this, UpdatesSettingsActivity::class.java)
                )
                overridePendingTransition(R.anim.fadeout, R.anim.fadein)
            }
            "settings" -> {
                log("Abriendo Ajustes para activar root/daemon…")
                startActivity(
                    Intent(this, SettingsUiActivity::class.java)
                )
                overridePendingTransition(R.anim.fadeout, R.anim.fadein)
            }
            "web" -> {
                val url: String? = intent.getStringExtra(EXTRA_URL)
                log("Abriendo " + url + " en el navegador…")
                try {
                    startActivity(
                        Intent(Intent.ACTION_VIEW, Uri.parse(url))
                    )
                } catch (e: ActivityNotFoundException) {
                    AppLog.error("Sin navegador para " + url, e)
                    Toast.makeText(
                        this, R.string.no_activities_for_url,
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
            "daemon" -> runDaemonCommand(
                intent.getStringExtra(EXTRA_DAEMON_COMMAND)
            )
            else -> runChecks(true)
        }
    }

    /**
     * Comando fijo del daemon (p. ej. «ruby -v») con salida en
     * vivo en el registro: proceso y resultado detallados.
     */
    private fun runDaemonCommand(command: String?) {
        if (mBusy || command == null)
            return
        mBusy = true
        progressVisible = true
        progressIndeterminate = true
        status = "Ejecutando «" + command + "» en el daemon…"
        log("Daemon: " + command)
        AppLog.command(command + "  [daemon, " + mName + "]")
        try {
            System.getTools().ruby.async(
                command,
                object : Raw.RawReceiver() {
                    override fun onNewLine(line: String?) {
                        log(line)
                    }

                    override fun onEnd(exitCode: Int) {
                        runOnUiThread {
                            mBusy = false
                            progressVisible = false
                            val result = if (exitCode == 0)
                                mName + " respondió correctamente " +
                                    "(código 0). Salida completa en " +
                                    "el registro."
                            else
                                "«" + command + "» terminó con " +
                                    "código " + exitCode +
                                    ". Revisa el registro."
                            status = result
                            AppLog.result(mName + ": " + result)
                            log(result)
                        }
                    }

                    override fun onDeath(signal: Int) {
                        runOnUiThread {
                            mBusy = false
                            progressVisible = false
                            val result = "El proceso de " + mName +
                                " murió por la señal " + signal +
                                " en el daemon."
                            status = result
                            AppLog.error(result)
                            log(result)
                        }
                    }
                })
        } catch (e: ChildManager.ChildNotStartedException) {
            mBusy = false
            progressVisible = false
            val msg = "El daemon no pudo iniciar «" + command +
                "». Comprueba que el core está instalado " +
                "(Actualizaciones) y root/daemon activo (Ajustes)."
            AppLog.error(mName + ": " + msg, e)
            status = msg
            log(msg)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        super.onBackPressed()
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    companion object {
        const val EXTRA_NAME: String = "ToolDetail.name"
        const val EXTRA_DESCRIPTION: String =
            "ToolDetail.description"
        const val EXTRA_ICON: String = "ToolDetail.icon"
        const val EXTRA_STATE: String = "ToolDetail.state"
        const val EXTRA_REASON: String = "ToolDetail.reason"
        const val EXTRA_NOTE: String = "ToolDetail.note"
        const val EXTRA_INSTALLED: String =
            "ToolDetail.installed"
        const val EXTRA_REQUIRES_ROOT: String =
            "ToolDetail.requiresRoot"
        const val EXTRA_COMPONENT: String =
            "ToolDetail.component"

        /** plugin | updates | settings | daemon | web | recheck */
        const val EXTRA_ACTION: String = "ToolDetail.action"
        const val EXTRA_ACTION_LABEL: String =
            "ToolDetail.actionLabel"
        const val EXTRA_PLUGIN_CLASS: String =
            "ToolDetail.pluginClass"
        const val EXTRA_DAEMON_COMMAND: String =
            "ToolDetail.daemonCommand"
        const val EXTRA_URL: String = "ToolDetail.url"

        /** Alternativa sin root: clase de plugin, o null. */
        const val EXTRA_ALT_PLUGIN_CLASS: String =
            "ToolDetail.altPluginClass"
        const val EXTRA_ALT_LABEL: String =
            "ToolDetail.altLabel"

        /** Versión instalada real del componente, o null. */
        const val EXTRA_VERSION: String =
            "ToolDetail.version"
    }
}
