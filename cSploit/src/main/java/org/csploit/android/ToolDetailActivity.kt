package org.csploit.android

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.ImageView
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import org.csploit.android.core.AppLog
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Plugin
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.gui.BrandHeader
import org.csploit.android.gui.LiveLog
import org.csploit.android.net.Target
import org.csploit.android.tools.Raw

/**
 * Pantalla detallada diseño 03 para cada herramienta de
 * Herramientas que no abre directamente su módulo (herramientas
 * del core no listas, internas, sin core o módulos bloqueados
 * por root/objetivo): mismo diseño que el escáner de puertos,
 * proceso de comprobación en vivo con registro, tabla
 * Campo|Detalle, resultado detallado y botón con la acción real
 * que ejecuta o desbloquea (abrir módulo, Actualizaciones,
 * Ajustes, ejecutar comprobación en el daemon, abrir web).
 * Ninguna tarjeta queda muerta ni en un diálogo pelado.
 */
class ToolDetailActivity : AppCompatActivity() {

    private var mLog: LiveLog? = null
    private var mStatus: TextView? = null
    private var mProgress: ProgressBar? = null
    private var mName: String = ""
    private var mBusy: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        if (getSharedPreferences("THEME", 0)
                .getBoolean("isDark", true)
        )
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        super.onCreate(savedInstanceState)
        setContentView(R.layout.tool_detail)

        val intent: Intent = this@ToolDetailActivity.intent
        mName = text(intent, EXTRA_NAME, "Herramienta")
        title = mName
        BrandHeader.installActionBar(this, title)

        val icon = findViewById<ImageView>(R.id.toolIcon)
        val iconRes = intent.getIntExtra(EXTRA_ICON, 0)
        if (iconRes != 0)
            icon.setImageResource(iconRes)
        findViewById<TextView>(R.id.toolName).text = mName
        findViewById<TextView>(R.id.toolDescription)
            .text = text(intent, EXTRA_DESCRIPTION, "")
        findViewById<TextView>(R.id.toolStateChip)
            .text = text(intent, EXTRA_STATE, "")
        val version: String? = intent.getStringExtra(EXTRA_VERSION)
        val versionView =
            findViewById<TextView>(R.id.toolVersion)
        // Sin versión registrada no se inventa ninguna: se
        // muestra el estado real en su lugar.
        versionView.text = if (version == null || version.isEmpty())
            text(intent, EXTRA_STATE, "")
        else
            "v" + version
        mStatus = findViewById(R.id.toolStatus)
        mProgress = findViewById(R.id.toolProgress)
        mLog = LiveLog(this)

        val action = text(intent, EXTRA_ACTION, "recheck")
        val actionLabel = text(
            intent, EXTRA_ACTION_LABEL,
            "Comprobar de nuevo"
        )
        val primaryLabel =
            findViewById<TextView>(R.id.toolPrimaryLabel)
        primaryLabel.text = actionLabel
        findViewById<View>(R.id.toolPrimaryButton)
            .setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    runPrimaryAction()
                }
            })

        val altClass: String? =
            intent.getStringExtra(EXTRA_ALT_PLUGIN_CLASS)
        val secondaryLabel =
            findViewById<TextView>(R.id.toolSecondaryLabel)
        if (altClass != null) {
            secondaryLabel.text = text(
                intent, EXTRA_ALT_LABEL,
                "Alternativa sin root"
            )
            findViewById<View>(R.id.toolSecondaryButton)
                .setOnClickListener(object : View.OnClickListener {
                    override fun onClick(v: View) {
                        openPlugin(altClass)
                    }
                })
        } else {
            secondaryLabel.text = "Comprobar de nuevo"
            findViewById<View>(R.id.toolSecondaryButton)
                .setOnClickListener(object : View.OnClickListener {
                    override fun onClick(v: View) {
                        runChecks(true)
                    }
                })
        }
        runChecks(false)
    }

    private fun text(intent: Intent, key: String, fallback: String): String {
        val value: String? = intent.getStringExtra(key)
        return if (value == null || value.isEmpty()) fallback else value
    }

    /**
     * Proceso de comprobación en vivo: objetivo, componente,
     * privilegio y módulo, con cada resultado en el registro y
     * en la tabla. Datos reales leídos ahora, no de la tarjeta.
     */
    private fun runChecks(again: Boolean) {
        if (mBusy)
            return
        mBusy = true
        mProgress!!.visibility = View.VISIBLE
        mProgress!!.isIndeterminate = false
        mProgress!!.progress = 10
        mStatus!!.text = "Comprobando " + mName + "…"
        if (again && mLog != null)
            mLog!!.log("Nueva comprobación pedida por el usuario.")
        Thread(object : Runnable {
            override fun run() {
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
                val shizuku =
                    PrivilegeProvider.isShizukuActive()
                val pluginClass: String? = intent.getStringExtra(
                    EXTRA_PLUGIN_CLASS
                )
                val plugin: Plugin? = if (pluginClass == null) null
                else findPlugin(pluginClass)

                runOnUiThread(object : Runnable {
                    override fun run() {
                        mProgress!!.progress = 55
                    }
                })
                if (mLog != null) {
                    mLog!!.log("Objetivo: " + targetText)
                    mLog!!.log(
                        if (component == null)
                            "Componente del core: no aplica."
                        else
                            "Componente «" + component + "»: " +
                                    (if (installed) "instalado."
                                    else "no instalado (ve a " +
                                            "Actualizaciones).")
                    )
                    mLog!!.log(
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
                        mLog!!.log(
                            "Módulo " + pluginClass + ": " +
                                    (if (plugin == null)
                                        "no disponible para este " +
                                                "objetivo."
                                    else
                                        "disponible.")
                        )
                }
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
                    .append(
                        if (root) "activo"
                        else "no activo"
                    )
                    .append(
                        if (requiresRoot)
                            " · requerido" else ""
                    )
                table.append("\nShizuku       ")
                    .append(
                        if (shizuku) "activo (shell)"
                        else "no activo"
                    )
                table.append("\nMódulo        ")
                    .append(
                        if (pluginClass == null) "—"
                        else pluginClass + (if (plugin == null)
                            " · no disponible"
                        else
                            " · disponible")
                    )
                val reason = text(
                    intent, EXTRA_REASON,
                    ""
                )
                val note = text(intent, EXTRA_NOTE, "")
                runOnUiThread(object : Runnable {
                    override fun run() {
                        mBusy = false
                        mProgress!!.progress = 100
                        mProgress!!.visibility = View.INVISIBLE
                        val checkedAt = java.text
                            .SimpleDateFormat(
                                "HH:mm",
                                java.util.Locale.ROOT
                            )
                            .format(java.util.Date())
                        findViewById<TextView>(
                            R.id.toolLastCheck
                        ).text =
                            "Última comprobación: hoy, " +
                                    checkedAt
                        findViewById<TextView>(
                            R.id.toolStatTarget
                        ).text =
                            targetText
                        val state = text(
                            intent,
                            EXTRA_STATE, ""
                        )
                        findViewById<TextView>(
                            R.id.toolFooterText
                        ).text =
                            if (state.contains("Lista"))
                                "Sistema listo · " +
                                        state.replace(
                                            "● ", ""
                                        )
                            else
                                "Acción necesaria · " +
                                        state.replace(
                                            "● ", ""
                                        )
                        findViewById<TextView>(
                            R.id.toolDetailTable
                        )
                            .text = table.toString()
                        findViewById<TextView>(
                            R.id.toolStatState
                        ).text =
                            text(
                                intent, EXTRA_STATE,
                                "—"
                            )
                        findViewById<TextView>(
                            R.id.toolStatPrivilege
                        ).text =
                            if (root) "Root/daemon"
                            else if (shizuku) "Shizuku"
                            else "Normal"
                        findViewById<TextView>(
                            R.id.toolStatComponent
                        ).text =
                            if (component == null) "—"
                            else component + (if (installed)
                                " · instalado"
                            else
                                " · no instalado")
                        val status =
                            StringBuilder(reason)
                        if (note.isNotEmpty()) {
                            if (status.isNotEmpty())
                                status.append("\n\n")
                            status.append(note)
                        }
                        mStatus!!.text = status.toString()
                        if (mLog != null)
                            mLog!!.log("Resultado: " + reason)
                    }
                })
            }
        }, "tool-detail-check").start()
    }

    private fun findPlugin(className: String): Plugin? {
        try {
            val plugins = System.getPlugins() ?: return null
            for (plugin in plugins) {
                if (plugin.javaClass.simpleName
                        .equals(className)
                )
                    return plugin
            }
        } catch (e: Exception) {
            AppLog.error("Buscando módulo " + className, e)
        }
        return null
    }

    private fun openPlugin(className: String?) {
        val plugin: Plugin? = if (className == null) null else findPlugin(className)
        if (plugin == null) {
            val msg = "El módulo " + className + " no está " +
                    "disponible para este objetivo."
            if (mLog != null)
                mLog!!.log(msg)
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            return
        }
        if (!System.checkNetworking(this))
            return
        System.setCurrentPlugin(plugin)
        if (mLog != null)
            mLog!!.log("Abriendo módulo " + className + "…")
        startActivity(Intent(this, plugin.javaClass))
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    private fun runPrimaryAction() {
        val intent: Intent = this@ToolDetailActivity.intent
        val action = text(intent, EXTRA_ACTION, "recheck")
        if ("plugin" == action) {
            openPlugin(intent.getStringExtra(EXTRA_PLUGIN_CLASS))
        } else if ("updates" == action) {
            if (mLog != null)
                mLog!!.log(
                    "Abriendo Actualizaciones para instalar " +
                            "el componente…"
                )
            startActivity(
                Intent(
                    this,
                    UpdatesSettingsActivity::class.java
                )
            )
            overridePendingTransition(
                R.anim.fadeout,
                R.anim.fadein
            )
        } else if ("settings" == action) {
            if (mLog != null)
                mLog!!.log(
                    "Abriendo Ajustes para activar " +
                            "root/daemon…"
                )
            startActivity(
                Intent(
                    this,
                    SettingsUiActivity::class.java
                )
            )
            overridePendingTransition(
                R.anim.fadeout,
                R.anim.fadein
            )
        } else if ("web" == action) {
            val url: String? = intent.getStringExtra(EXTRA_URL)
            if (mLog != null)
                mLog!!.log("Abriendo " + url + " en el navegador…")
            try {
                startActivity(
                    Intent(
                        Intent.ACTION_VIEW,
                        Uri.parse(url)
                    )
                )
            } catch (e: ActivityNotFoundException) {
                AppLog.error("Sin navegador para " + url, e)
                Toast.makeText(
                    this,
                    R.string.no_activities_for_url,
                    Toast.LENGTH_LONG
                ).show()
            }
        } else if ("daemon" == action) {
            runDaemonCommand(
                intent.getStringExtra(
                    EXTRA_DAEMON_COMMAND
                )
            )
        } else {
            runChecks(true)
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
        mProgress!!.visibility = View.VISIBLE
        mProgress!!.isIndeterminate = true
        mStatus!!.text = "Ejecutando «" + command +
                "» en el daemon…"
        if (mLog != null)
            mLog!!.log("Daemon: " + command)
        AppLog.command(command + "  [daemon, " + mName + "]")
        try {
            System.getTools().ruby.async(
                command,
                object : Raw.RawReceiver() {
                    override fun onNewLine(line: String?) {
                        if (mLog != null)
                            mLog!!.log(line)
                    }

                    override fun onEnd(exitCode: Int) {
                        runOnUiThread(object : Runnable {
                            override fun run() {
                                mBusy = false
                                mProgress!!.visibility =
                                    View.INVISIBLE
                                val result = if (exitCode == 0)
                                    mName + " respondió " +
                                            "correctamente " +
                                            "(código 0). Salida " +
                                            "completa en el " +
                                            "registro."
                                else
                                    "«" + command +
                                            "» terminó con " +
                                            "código " + exitCode +
                                            ". Revisa el registro."
                                mStatus!!.text = result
                                AppLog.result(
                                    mName + ": " +
                                            result
                                )
                                if (mLog != null)
                                    mLog!!.log(result)
                            }
                        })
                    }

                    override fun onDeath(signal: Int) {
                        runOnUiThread(object : Runnable {
                            override fun run() {
                                mBusy = false
                                mProgress!!.visibility =
                                    View.INVISIBLE
                                val result = "El proceso de " +
                                        mName + " murió por " +
                                        "la señal " + signal +
                                        " en el daemon."
                                mStatus!!.text = result
                                AppLog.error(result)
                                if (mLog != null)
                                    mLog!!.log(result)
                            }
                        })
                    }
                })
        } catch (e: ChildManager.ChildNotStartedException) {
            mBusy = false
            mProgress!!.visibility = View.INVISIBLE
            val msg = "El daemon no pudo iniciar «" + command +
                    "». Comprueba que el core está instalado " +
                    "(Actualizaciones) y root/daemon activo " +
                    "(Ajustes)."
            AppLog.error(mName + ": " + msg, e)
            mStatus!!.text = msg
            if (mLog != null)
                mLog!!.log(msg)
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
