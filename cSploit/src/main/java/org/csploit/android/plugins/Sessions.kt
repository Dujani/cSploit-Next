/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *             Massimo Dragano aka tux_mind <massimo.dragano@gmail.com>
 *
 * dSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * dSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with dSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.plugins

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color as ComposeColor
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R
import org.csploit.android.core.AppLog
import org.csploit.android.core.Plugin
import org.csploit.android.core.System
import org.csploit.android.gui.dialogs.ChoiceDialog
import org.csploit.android.gui.dialogs.ConfirmDialog
import org.csploit.android.gui.dialogs.ErrorDialog
import org.csploit.android.gui.dialogs.ListChoiceDialog
import org.csploit.android.net.Target
import org.csploit.android.net.metasploit.RPCClient
import org.csploit.android.net.metasploit.Session
import org.csploit.android.net.metasploit.ShellSession
import java.nio.charset.StandardCharsets
import java.util.ArrayList
import java.util.HashMap
import java.util.HashSet
import java.util.Locale

/**
 * Consola remota (imagen aprobada): izquierda, gestión de
 * sesiones con buscador, héroe de la sesión activa, Abrir
 * consola/Cerrar, Sesiones abiertas y Nueva conexión; derecha
 * desplegada, pestañas por sesión, lista lateral, terminal real
 * de la sesión Metasploit (shell vía msfrpcd) y
 * Duración/Comandos/Salida/Estado medidos en la app.
 *
 * <p>Solo sesiones reales de Metasploit: sin RPC o sin sesiones
 * se dice en pantalla y no se inventa ninguna conexión SSH.</p>
 */
open class Sessions : Plugin(
    R.string.sessions, R.string.sessions_desc,
    arrayOf(
        Target.Type.ENDPOINT,
        Target.Type.REMOTE
    ),
    Plugin.NO_LAYOUT,
    R.drawable.ic_hex_sessions
) {

    override fun hasComposeContent(): Boolean = true

    // Su cabecera Compose ya trae volver: no duplicarlo.
    override fun hasOwnComposeBack(): Boolean = true

    private val mStatus = ComposeTextState()
    private val mProgress = ComposeProgressState().apply {
        visibility = View.INVISIBLE
        isIndeterminate = true
    }
    private var mLog: ComposeLiveLog? = null
    private val mSearch = ComposeEditState()
    private val mHeroIcon =
        ComposeImageState(R.drawable.ic_hex_computer)
    private val mHeroName = ComposeTextState("Sin sesiones")
    private val mHeroDetail = ComposeTextState()
    private val mHeroChip = ComposeTextState("Sin sesión")
    private val mHeroDuration = ComposeTextState("00:00:00")
    private val mCount = ComposeTextState("0")
    private val mSeeAll = ComposeTextState("Ver todas")
    private val mEmpty = ComposeTextState()
    private val mSessions = mutableStateListOf<Session>()
    private val mPrompt = ComposeTextState()
    private val mConnected = ComposeTextState("● Conectado")
    private val mTypeChip = ComposeTextState()
    private val mOutput = ComposeTextState()
    private val mInput = ComposeEditState().apply {
        hint = "Escribe un comando…"
    }
    private val mSecurityTitle =
        ComposeTextState("Sesión Metasploit")
    private val mSecurityDetail = ComposeTextState()
    private val mStatDuration = ComposeTextState("00:00:00")
    private val mStatCommands =
        ComposeTextState("0 ejecutados")
    private val mStatOutput = ComposeTextState("0 B")
    private val mStatState = ComposeTextState("Sin sesión")

    private var mSelected: Session? by mutableStateOf(null)
    private var mShowAll: Boolean by mutableStateOf(false)
    private var mExpandedOpen: Boolean by mutableStateOf(false)
    private var mFilterType: String? = null
    private val mOutputs: MutableMap<String, StringBuilder> =
        HashMap()
    private val mCommandCounts: MutableMap<String, Int> =
        HashMap()
    private val mTicker: Handler =
        Handler(Looper.getMainLooper())
    private var UIThread: Sessions? = null

    private val mTick: Runnable = object : Runnable {
        override fun run() {
            updateDurations()
            mTicker.postDelayed(this, 1000L)
        }
    }

    private fun setStatus(text: String?) {
        runOnUiThread(object : Runnable {
            override fun run() {
                mStatus.setText(text)
            }
        })
    }

    /** Sesiones reales conocidas en todos los objetivos. */
    private fun allSessions(): MutableList<Session> {
        val list = ArrayList<Session>()
        val seen: MutableSet<String> = HashSet()
        for (target in System.getTargets()) {
            if (target == null || target.getSessions() == null)
                continue
            for (session in target.getSessions()) {
                val key = if (session.getUuid() != null)
                    session.getUuid()!!
                else
                    "job:" + session.getJobId()
                if (seen.add(key))
                    list.add(session)
            }
        }
        val current: Target? = System.getCurrentTarget()
        if (current != null && current.getSessions() != null) {
            for (session in current.getSessions()) {
                val key = if (session.getUuid() != null)
                    session.getUuid()!!
                else
                    "job:" + session.getJobId()
                if (seen.add(key))
                    list.add(session)
            }
        }
        return list
    }

    private fun sessionKey(session: Session): String {
        return if (session.getUuid() != null) session.getUuid()!!
            else "job:" + session.getJobId()
    }

    private fun sessionName(session: Session): String {
        val target: Target? = session.getTarget()
        if (target != null)
            return target.toString()
        if (session.getTargetHost() != null)
            return session.getTargetHost()!!
        return "Sesión " + session.getJobId()
    }

    private fun sessionAddress(session: Session): String? {
        var host: String? = session.getHost()
        if (host == null || host.isEmpty())
            host = session.getTargetHost()
        if (host == null || host.isEmpty())
            host = if (session.getTarget() == null) "?"
                else session.getTarget()
                    .getCommandLineRepresentation()
        return if (session.getPort() > 0)
            host + ":" + session.getPort() else host
    }

    private fun sessionType(session: Session): String {
        val type: String? = session.getType()
        return if (type == null || type.isEmpty())
            "Metasploit" else type
    }

    private fun sessionIcon(session: Session): Int {
        val target: Target? = session.getTarget()
        return if (target == null) session.getResourceId()
            else target.getDrawableResourceId()
    }

    private fun durationText(session: Session): String {
        val seconds = Math.max(
            0L,
            (java.lang.System.currentTimeMillis() -
                session.getOpenedAt()) / 1000
        )
        return String.format(
            Locale.ROOT, "%02d:%02d:%02d",
            seconds / 3600, (seconds / 60) % 60,
            seconds % 60
        )
    }

    private fun matchesSearch(session: Session): Boolean {
        val query = mSearch.text.trim()
                .lowercase(Locale.ROOT)
        if (mFilterType != null &&
            !sessionType(session)
                .equals(mFilterType, ignoreCase = true)
        )
            return false
        if (query.isEmpty())
            return true
        val haystack = (sessionName(session) + " " +
            sessionAddress(session) + " " +
            sessionType(session) + " " +
            session.getDescription().toString())
            .lowercase(Locale.ROOT)
        return haystack.contains(query)
    }

    private fun select(session: Session?, openExpanded: Boolean) {
        mSelected = session
        if (session != null)
            System.setCurrentSession(session)
        renderAll()
        if (openExpanded && session != null)
            setExpanded(true)
    }

    private fun renderAll() {
        val all = allSessions()
        mSessions.clear()
        mSessions.addAll(all)
        if (mSelected != null && !all.contains(mSelected))
            mSelected = null
        if (mSelected == null && !all.isEmpty())
            mSelected = all.get(0)
        renderHero(all)
        renderRows(all)
        renderExpanded(all)
    }

    private fun renderHero(all: MutableList<Session>) {
        mCount.setText(all.size.toString())
        if (mSelected == null) {
            val target: Target? = System.getCurrentTarget()
            mHeroName.setText(
                    if (target == null)
                        "Sin objetivo" else target.toString()
                )
            mHeroDetail.setText(
                    if (target == null)
                        "Elige un dispositivo"
                    else
                        target.getCommandLineRepresentation() +
                            " • Sin sesiones"
                )
            run {
                mHeroChip.setText("Sin sesión")
                mHeroChip.setBackgroundResource(
                    R.drawable.bg_chip_closed_ui
                )
                mHeroChip.setTextColor(0xFFB9D8C0.toInt())
            }
            mHeroDuration.setText("00:00:00")
            if (target != null)
                mHeroIcon.setImageResource(
                    target.getDrawableResourceId()
                )
            return
        }
        mHeroIcon.setImageResource(sessionIcon(mSelected!!))
        mHeroName.setText(sessionName(mSelected!!))
        mHeroDetail.setText(
                sessionAddress(mSelected!!) +
                    " • " + sessionType(mSelected!!)
            )
        run {
            val active = mSelected!!.isRunning()
            mHeroChip.setText(
                if (active)
                    "● Sesión activa" else "● Finalizada"
            )
            mHeroChip.setBackgroundResource(
                if (active)
                    R.drawable.bg_chip_open_ui
                else
                    R.drawable.bg_chip_closed_ui
            )
            mHeroChip.setTextColor(
                if (active)
                    0xFF39FF6A.toInt() else 0xFFB9D8C0.toInt()
            )
        }
        mHeroDuration.setText(durationText(mSelected!!))
    }

    private fun renderRows(all: MutableList<Session>) {
        val visible = ArrayList<Session>()
        for (session in all)
            if (matchesSearch(session))
                visible.add(session)
        mSeeAll.setText(
            if (visible.size > 4)
                (if (mShowAll) "Ver menos" else "Ver todas")
            else
                ""
        )
        mEmpty.visibility = if (visible.isEmpty())
            View.VISIBLE else View.GONE
        mEmpty.setText(
            if (all.isEmpty())
                "No hay sesiones abiertas. Ejecuta antes " +
                    "un exploit desde Vulnerabilidades o " +
                    "comprueba que msfrpcd está activo " +
                    "(core + root/daemon)."
            else
                "Ninguna sesión coincide con la búsqueda" +
                    (if (mFilterType == null) "."
                    else " y el filtro " + mFilterType + ".")
        )
    }

    /** Sesiones visibles tras busqueda/filtro, para Compose. */
    private fun visibleSessions(): List<Session> {
        val visible = ArrayList<Session>()
        for (session in mSessions)
            if (matchesSearch(session))
                visible.add(session)
        return visible
    }

    private fun promptOf(session: Session): String {
        var user: String? = session.getUsername()
        if (user == null || user.trim().isEmpty())
            user = sessionType(session)
        return user + "@" + sessionName(session) + ":~#"
    }

    private fun outputOf(session: Session): StringBuilder {
        val key = sessionKey(session)
        var output = mOutputs.get(key)
        if (output == null) {
            output = StringBuilder()
            output.append("Sesión Metasploit #")
                .append(session.getJobId())
                .append(" · ").append(sessionType(session))
                .append("\nObjetivo: ")
                .append(sessionName(session)).append(" (")
                .append(sessionAddress(session)).append(")")
            val description: String? = session.getDescription()
            if (description != null &&
                !description.trim().isEmpty()
            )
                output.append("\n").append(
                    description.trim()
                )
            val info: String? = session.getInfo()
            if (info != null &&
                !info.trim().isEmpty()
            )
                output.append("\n").append(
                    info.trim()
                )
            val exploit = session.getExploit()
            if (exploit != null)
                output.append("\nExploit: ").append(
                    exploit.getName()
                )
            val payload = session.getPayload()
            if (payload != null)
                output.append("\nPayload: ").append(
                    payload.getName()
                )
            output.append(
                if (System.getMsfRpc() != null)
                    "\nConectado vía msfrpcd.\n"
                else
                    "\nSin conexión RPC con msfrpcd.\n"
            )
            if (!session.haveShell())
                output.append(
                    "Esta sesión no expone shell: " +
                        "la consola es de solo lectura.\n"
                )
            output.append("\n").append(promptOf(session))
                .append(' ')
            mOutputs.put(key, output)
        }
        return output
    }

    private fun renderExpanded(all: MutableList<Session>) {
        // Pestanas y lista lateral las deriva Compose de
        // mSessions/mSelected; aqui quedan prompt/estado.
        if (mSelected == null) {
            mPrompt.setText("Sin sesión seleccionada")
            mConnected.setText("● Sin conexión")
            mConnected.setTextColor(0xFFB9D8C0.toInt())
            mOutput.setText(
                "No hay sesiones abiertas de " +
                    "Metasploit.\nEjecuta antes un exploit " +
                    "desde Vulnerabilidades o comprueba " +
                    "que msfrpcd está activo " +
                    "(core + root/daemon)."
            )
            updateStats()
            return
        }
        mPrompt.setText(promptOf(mSelected!!))
        val connected = mSelected!!.isRunning() &&
            System.getMsfRpc() != null
        mConnected.setText(
            if (connected)
                "● Conectado" else "● Sin conexión"
        )
        mConnected.setTextColor(
            if (connected)
                0xFF39FF6A.toInt() else 0xFFFFB020.toInt()
        )
        mTypeChip.setText(
            sessionType(mSelected!!) +
                (if (mSelected!!.getPort() > 0)
                    " :" + mSelected!!.getPort() else "")
        )
        val type = sessionType(mSelected!!)
            .lowercase(Locale.ROOT)
        mSecurityTitle.setText(
            if (type.contains("ssh"))
                "Conexión cifrada SSH"
            else
                "Sesión Metasploit"
        )
        mSecurityDetail.setText(
            if (System.getMsfRpc() != null)
                "msfrpcd · " + sessionType(mSelected!!)
            else
                "Sin RPC · core/root"
        )
        mOutput.setText(outputOf(mSelected!!).toString())
        mInput.isEnabled = mSelected!!.haveShell() && connected
        mInput.hint = if (mSelected!!.haveShell())
            "Escribe un comando…"
        else
            "Sesión sin shell"
        updateStats()
        scrollOutput()
    }

    private fun updateStats() {
        if (mSelected == null) {
            mStatDuration.setText("00:00:00")
            mStatCommands.setText("0 ejecutados")
            mStatOutput.setText("0 B")
            mStatState.setText("Sin sesión")
            return
        }
        val key = sessionKey(mSelected!!)
        val commands: Int? = mCommandCounts.get(key)
        val output: StringBuilder? = mOutputs.get(key)
        val bytes = if (output == null) 0
            else output.toString().toByteArray(
                StandardCharsets.UTF_8
            ).size
        mStatDuration.setText(durationText(mSelected!!))
        mStatCommands.setText(
                (if (commands == null)
                    0 else commands).toString() + " ejecutados"
            )
        mStatOutput.setText(
                if (bytes < 1024)
                    bytes.toString() + " B"
                else
                    String.format(
                        Locale.ROOT, "%.1f KB",
                        bytes / 1024f
                    )
            )
        mStatState.setText(
                if (mSelected!!.isRunning())
                    "Sesión activa" else "Finalizada"
            )
    }

    private fun updateDurations() {
        if (mSelected != null) {
            mHeroDuration.setText(durationText(mSelected!!))
            mStatDuration.setText(durationText(mSelected!!))
        }
    }

    private fun scrollOutput() {
        // El autoscroll lo hace Compose al cambiar mOutput.
    }

    private fun setExpanded(open: Boolean) {
        mExpandedOpen = open
        if (open)
            renderAll()
    }

    private fun appendOutput(session: Session, text: String?) {
        outputOf(session).append(text)
        runOnUiThread(object : Runnable {
            override fun run() {
                if (session === mSelected) {
        mOutput.setText(
                        outputOf(session).toString()
                    )
                    scrollOutput()
                }
                updateStats()
            }
        })
    }

    private fun sendCommand() {
        if (mSelected == null)
            return
        val session = mSelected!!
        val command = mInput.text.trim()
        if (command.isEmpty())
            return
        if (session !is ShellSession ||
            !session.haveShell()
        ) {
            Toast.makeText(
                this,
                "Esta sesión no expone shell.",
                Toast.LENGTH_LONG
            ).show()
            return
        }
        mInput.setText("")
        val key = sessionKey(session)
        val count: Int? = mCommandCounts.get(key)
        mCommandCounts.put(key, if (count == null) 1 else count + 1)
        appendOutput(session, command + "\n")
        if (mLog != null)
            mLog!!.log(
                "Comando en sesión #" +
                    session.getJobId() + ": " + command
            )
        AppLog.log(
            "CONSOLA", "Comando en sesión Metasploit #" +
                session.getJobId() + " de " +
                sessionName(session)
        )
        session.addCommand(
            command,
            object : ShellSession.RpcShellReceiver() {
                override fun onNewLine(line: String?) {
                    appendOutput(session, line + "\n")
                }

                override fun onEnd(exitValue: Int) {
                    appendOutput(
                        session,
                        promptOf(session) + " "
                    )
                    if (exitValue != 0)
                        runOnUiThread(object : Runnable {
                            override fun run() {
                                Toast.makeText(
                                    this@Sessions,
                                    getString(
                                        R.string
                                            .ui_command_returned,
                                        exitValue
                                    ),
                                    Toast.LENGTH_LONG
                                )
                                    .show()
                            }
                        })
                }

                override fun onRpcClosed() {
                    appendOutput(
                        session,
                        "\n[RPC cerrado]\n" +
                            promptOf(session) +
                            " "
                    )
                    setStatus(
                        getString(
                            R.string
                                .ui_rpc_channel_closed
                        )
                    )
                }

                override fun onTimedOut() {
                    appendOutput(
                        session,
                        "\n[Comando agotado]\n" +
                            promptOf(session) +
                            " "
                    )
                    setStatus(
                        getString(
                            R.string
                                .ui_command_timed_out
                        )
                    )
                }
            }
        )
        updateStats()
    }

    private fun confirmClose(session: Session?) {
        if (session == null)
            return
        ConfirmDialog(
            "Cerrar sesión",
            "¿Cerrar la sesión de " + sessionName(session) +
                " (" + sessionAddress(session) + ")?",
            this, object : ConfirmDialog.ConfirmDialogListener {
                override fun onConfirm() {
                    closeSession(session)
                }

                override fun onCancel() {
                }
            }
        ).show()
    }

    private fun closeSession(session: Session) {
        session.stopSession()
        for (target in System.getTargets())
            if (target.getSessions() != null)
                target.getSessions().remove(session)
        val current: Target? = System.getCurrentTarget()
        if (current != null && current.getSessions() != null)
            current.getSessions().remove(session)
        if (mSelected === session)
            mSelected = null
        val msg = "Sesión cerrada: " + sessionName(session)
        setStatus(msg)
        if (mLog != null)
            mLog!!.log(msg)
        AppLog.log("CONSOLA", msg)
        renderAll()
    }

    private fun showSessionOptions(session: Session) {
        val choices = ArrayList<Int>()
        choices.add(R.string.show_full_description)
        if (session.haveShell())
            choices.add(R.string.open_shell)
        if (session.isMeterpreter()) {
            val currentTarget: Target? = System.getCurrentTarget()
            val deviceOs: String? = if (currentTarget == null) null
                else currentTarget.getDeviceOS()
            if (deviceOs == null || deviceOs.trim().isEmpty())
                Toast.makeText(
                    this,
                    R.string.ui_os_not_detected_sessions,
                    Toast.LENGTH_LONG
                ).show()
            else if (deviceOs.lowercase(Locale.ROOT)
                    .contains("windows")
            )
                choices.add(R.string.clear_event_log)
        }
        choices.add(R.string.delete)
        ListChoiceDialog(
            R.string.choose_an_option,
            Array<Int?>(choices.size) { i -> choices.get(i) },
            this, object : ChoiceDialog.ChoiceDialogListener {
                override fun onChoice(choice: Int) {
                    if (choice < 0 || choice >= choices.size)
                        return
                    when (choices.get(choice)) {
                        R.string.open_shell -> {
                            select(session, true)
                        }

                        R.string.show_full_description -> {
                            var message: String =
                                if (session.getDescription() == null)
                                    "" else session
                                    .getDescription()!!
                            val info: String? = session.getInfo()
                            if (info != null &&
                                info.length > 0
                            )
                                message += "\n\nInfo:\n" +
                                    info
                            ErrorDialog(
                                sessionName(session),
                                message, this@Sessions
                            ).show()
                        }

                        R.string.clear_event_log -> {
                            (session as ShellSession).addCommand(
                                "clearev",
                                object :
                                    ShellSession.RpcShellReceiver() {
                                    override fun onNewLine(
                                        line: String?
                                    ) {
                                    }

                                    override fun onEnd(
                                        exitValue: Int
                                    ) {
                                        Toast.makeText(
                                            this@Sessions,
                                            getString(
                                                R.string
                                                    .ui_command_returned,
                                                exitValue
                                            ),
                                            Toast.LENGTH_LONG
                                        )
                                            .show()
                                    }

                                    override fun onRpcClosed() {
                                        Toast.makeText(
                                            this@Sessions,
                                            R.string
                                                .ui_rpc_channel_closed,
                                            Toast.LENGTH_LONG
                                        )
                                            .show()
                                    }

                                    override fun onTimedOut() {
                                        Toast.makeText(
                                            this@Sessions,
                                            R.string
                                                .ui_command_timed_out,
                                            Toast.LENGTH_LONG
                                        )
                                            .show()
                                    }
                                }
                            )
                        }

                        R.string.delete -> {
                            confirmClose(session)
                        }

                        else -> {
                        }
                    }
                }
            }
        ).show()
    }

    private fun showNewConnection() {
        val options = arrayOf(
            "Actualizar sesiones de Metasploit",
            "Buscar vulnerabilidades del objetivo",
            "Estado de msfrpcd"
        )
        ListChoiceDialog(
            "Nueva conexión", options, this,
            object : ChoiceDialog.ChoiceDialogListener {
                override fun onChoice(choice: Int) {
                    if (choice == 0) {
                        refreshSessions()
                    } else if (choice == 1) {
                        startActivity(
                            Intent(
                                this@Sessions,
                                ExploitFinder::class.java
                            )
                        )
                        overridePendingTransition(
                            R.anim.fadeout, R.anim.fadein
                        )
                    } else if (choice == 2) {
                        val msg = if (System.getMsfRpc() == null)
                            getString(
                                R.string
                                    .ui_msf_rpc_not_connected
                            ) + " Instala el core en " +
                                "Actualizaciones y activa " +
                                "root/daemon en Ajustes."
                        else
                            "msfrpcd conectado: " +
                                allSessions().size +
                                " sesión(es) abierta(s)."
                        ErrorDialog(
                            "Estado de msfrpcd",
                            msg, this@Sessions
                        ).show()
                    }
                }
            }
        ).show()
    }

    private fun refreshSessions() {
        if (System.getMsfRpc() == null) {
            val msg = getString(
                R.string
                    .ui_msf_rpc_not_connected
            ) + " Las sesiones de Metasploit necesitan el " +
                "core instalado (Actualizaciones) y " +
                "root/daemon activo (Ajustes) para " +
                "arrancar msfrpcd."
            setStatus(msg)
            if (mLog != null)
                mLog!!.log(msg)
            renderAll()
            return
        }
        val target: Target? = System.getCurrentTarget()
        setStatus(
            "Consultando sesiones reales de Metasploit" +
                (if (target == null) "…"
                else " para " + target
                    .getCommandLineRepresentation() + "…")
        )
        mProgress.visibility = View.VISIBLE
        Thread(object : Runnable {
            override fun run() {
                System.getMsfRpc()!!.updateSessions()
                runOnUiThread(object : Runnable {
                    override fun run() {
                        if (isFinishing() || isDestroyed())
                            return
                        mProgress.visibility = View.INVISIBLE
                        val all = allSessions()
                        if (all.isEmpty()) {
                            val msg = getString(
                                R.string
                                    .no_opened_sessions
                            ) + " Ejecuta antes un exploit " +
                                "desde Vulnerabilidades o " +
                                "comprueba que msfrpcd está " +
                                "activo (core + root/daemon)."
                            setStatus(msg)
                            if (mLog != null)
                                mLog!!.log(msg)
                        } else {
                            setStatus(
                                all.size.toString() +
                                    " sesión(es) abierta(s). " +
                                    "Toca una para abrir su " +
                                    "consola; mantén pulsado " +
                                    "para más opciones."
                            )
                            if (mLog != null)
                                mLog!!.log(
                                    all.size.toString() +
                                        " sesión(es) " +
                                        "encontrada(s)."
                                )
                        }
                        renderAll()
                    }
                })
            }
        }, "sessions-refresh").start()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        UIThread = this
        mLog = ComposeLiveLog(this)
        mSearch.afterTextChanged = { renderAll() }
        renderAll()
        refreshSessions()
        mTicker.postDelayed(mTick, 1000L)
    }

    private fun onOpenConsoleClick() {
        if (mSelected == null) {
            Toast.makeText(
                this,
                R.string.no_opened_sessions,
                Toast.LENGTH_LONG
            ).show()
            refreshSessions()
        } else {
            setExpanded(true)
        }
    }

    private fun onMenuClick() {
        if (mSelected != null)
            showSessionOptions(mSelected!!)
        else
            showNewConnection()
    }

    private fun onCopyClick() {
        val clipboard = getSystemService(
            Context.CLIPBOARD_SERVICE
        ) as ClipboardManager?
        if (clipboard != null) {
            clipboard.setPrimaryClip(
                ClipData.newPlainText(
                    "Consola remota",
        mOutput.text
                )
            )
            Toast.makeText(
                this,
                "Salida copiada",
                Toast.LENGTH_SHORT
            ).show()
        }
    }


    /** Pantalla Compose pura (lista + consola, sin XML). */
    @Composable
    override fun ComposeContent() {
        PluginScreen(this, scroll = false) {
            if (mExpandedOpen) {
                ExpandedConsole()
            } else {
                SessionList()
            }
        }
    }

    @Composable
    private fun SessionList() {
        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
        ) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "←", color = ComposeColor.White,
                    fontSize = 24.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .size(44.dp)
                        .clickable { onBackPressed() }
                        .padding(top = 6.dp)
                )
                Column(
                    Modifier.weight(1f),
                    horizontalAlignment =
                        Alignment.CenterHorizontally
                ) {
                    Text(
                        "Consola remota",
                        color = ComposeColor.White,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        "Gestiona tus sesiones",
                        color = PluginColors.Muted,
                        fontSize = 13.sp
                    )
                }
                Box(
                    modifier = Modifier
                        .size(42.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(PluginColors.ChipBg)
                        .border(
                            1.dp, PluginColors.Border,
                            RoundedCornerShape(10.dp)
                        )
                        .clickable { showNewConnection() },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        "+", color = ComposeColor.White,
                        fontSize = 24.sp
                    )
                }
                Text(
                    "⋮", color = ComposeColor.White,
                    fontSize = 24.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .size(width = 40.dp, height = 44.dp)
                        .clickable { onMenuClick() }
                        .padding(top = 6.dp)
                )
            }
            Spacer(Modifier.height(10.dp))
            Row(
                Modifier
                    .fillMaxWidth()
                    .height(52.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    Modifier
                        .weight(1f)
                        .height(52.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(PluginColors.ChipBg)
                        .border(
                            1.dp, PluginColors.Border,
                            RoundedCornerShape(10.dp)
                        )
                        .padding(horizontal = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "⌕", color = PluginColors.Muted,
                        fontSize = 20.sp
                    )
                    Spacer(Modifier.width(6.dp))
                    Box(Modifier.weight(1f)) {
                        PluginTextField(
                            state = mSearch,
                            hint = "Buscar sesión o IP…",
                            height = 44.dp,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
                Spacer(Modifier.width(8.dp))
                Box(
                    modifier = Modifier
                        .size(width = 50.dp, height = 52.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(PluginColors.ChipBg)
                        .border(
                            1.dp, PluginColors.Border,
                            RoundedCornerShape(10.dp)
                        )
                        .clickable { showTypeFilter() }
                        .padding(13.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Image(
                        painter = painterResource(
                            R.drawable.ic_hex_filter
                        ),
                        contentDescription = "Filtrar sesiones",
                        modifier = Modifier.size(24.dp)
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            PluginCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    PluginIconBox(
                        mHeroIcon.imageRes
                            ?: R.drawable.ic_hex_computer
                    )
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        StateText(
                            mHeroName, fontSize = 19.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1
                        )
                        StateText(
                            mHeroDetail,
                            color = ComposeColor(0xFFD7E8DA),
                            fontSize = 14.sp, maxLines = 1
                        )
                    }
                    Column(
                        horizontalAlignment = Alignment.End
                    ) {
                        StateChip(
                            mHeroChip,
                            color = PluginColors.Muted
                        )
                        Spacer(Modifier.height(6.dp))
                        StateText(
                            mHeroDuration,
                            color = PluginColors.Muted,
                            fontSize = 12.sp
                        )
                    }
                }
                if (mProgress.visibility == View.VISIBLE) {
                    Spacer(Modifier.height(12.dp))
                    PluginProgress(mProgress)
                }
                Spacer(Modifier.height(9.dp))
                StateText(
                    mStatus,
                    color = ComposeColor(0xFFD7E8DA),
                    fontSize = 13.sp
                )
            }
            Spacer(Modifier.height(12.dp))
            Row(
                Modifier
                    .fillMaxWidth()
                    .height(54.dp)
            ) {
                PrimaryButton(
                    text = "⌗  Abrir consola",
                    onClick = { onOpenConsoleClick() },
                    modifier = Modifier.weight(1f),
                    height = 54.dp
                )
                Spacer(Modifier.width(10.dp))
                OutlineButton(
                    text = "Cerrar",
                    onClick = { confirmClose(mSelected) },
                    modifier = Modifier.weight(1f),
                    height = 54.dp
                )
            }
            Spacer(Modifier.height(16.dp))
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "Sesiones abiertas",
                    color = ComposeColor.White,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.width(8.dp))
                StateChip(mCount)
                Spacer(Modifier.weight(1f))
                if (mSeeAll.displayText().isNotEmpty()) {
                    StateText(
                        mSeeAll,
                        color = PluginColors.Phosphor,
                        fontSize = 13.sp,
                        modifier = Modifier
                            .clickable {
                                mShowAll = !mShowAll
                                renderAll()
                            }
                            .padding(4.dp)
                    )
                }
            }
            if (mEmpty.visibility != View.GONE) {
                Spacer(Modifier.height(12.dp))
                StateText(
                    mEmpty,
                    color = PluginColors.Muted,
                    fontSize = 13.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            Spacer(Modifier.height(10.dp))
            val visible = visibleSessions()
            val limit = if (mShowAll) visible.size
                else minOf(4, visible.size)
            for (i in 0 until limit) {
                SessionRow(visible[i], compact = false)
                Spacer(Modifier.height(8.dp))
            }
            Spacer(Modifier.height(8.dp))
            Text(
                "Nueva conexión",
                color = ComposeColor.White,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(10.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .border(
                        1.dp, PluginColors.Phosphor,
                        RoundedCornerShape(14.dp)
                    )
                    .clickable { showNewConnection() },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    "+  Conectar dispositivo",
                    color = PluginColors.Phosphor,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold
                )
            }
            Spacer(Modifier.height(12.dp))
            LiveLogPanel(mLog)
        }
    }

    @OptIn(ExperimentalFoundationApi::class)
    @Composable
    private fun SessionRow(session: Session, compact: Boolean) {
        val active = session.isRunning()
        var info: String? = session.getInfo()
        if (info == null || info.trim().isEmpty())
            info = session.getDescription()
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(
                    if (session === mSelected)
                        PluginColors.CardMid
                    else PluginColors.CardTop
                )
                .border(
                    1.dp,
                    if (session === mSelected)
                        PluginColors.Border
                    else PluginColors.BorderDim,
                    RoundedCornerShape(14.dp)
                )
                .combinedClickable(
                    onClick = { select(session, true) },
                    onLongClick = {
                        showSessionOptions(session)
                    }
                )
                .padding(11.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            PluginIconBox(
                sessionIcon(session), size = 46.dp,
                iconPadding = 9.dp
            )
            Spacer(Modifier.width(11.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    sessionName(session),
                    color = ComposeColor.White,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    if (compact) sessionAddress(session) ?: ""
                    else sessionAddress(session) + " • " +
                        sessionType(session),
                    color = ComposeColor(0xFFD7E8DA),
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (!compact && info != null &&
                    info.trim().isNotEmpty()
                ) {
                    Text(
                        info.trim(),
                        color = PluginColors.Muted,
                        fontSize = 11.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Column(horizontalAlignment = Alignment.End) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(PluginColors.ChipBg)
                        .border(
                            1.dp,
                            if (active) PluginColors.Phosphor
                            else PluginColors.BorderDim,
                            RoundedCornerShape(10.dp)
                        )
                        .padding(
                            horizontal = 8.dp, vertical = 3.dp
                        )
                ) {
                    Text(
                        if (active) "● Activa"
                        else "● Finalizada",
                        color = if (active)
                            PluginColors.Phosphor
                        else PluginColors.Muted,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
                Spacer(Modifier.height(5.dp))
                Text(
                    durationText(session),
                    color = PluginColors.Muted,
                    fontSize = 11.sp
                )
            }
            Text(
                "›", color = PluginColors.Muted,
                fontSize = 22.sp,
                modifier = Modifier.padding(start = 4.dp)
            )
        }
    }

    @Composable
    private fun ExpandedConsole() {
        val outputScroll = rememberScrollState()
        val outputText = mOutput.displayText()
        LaunchedEffect(outputText) {
            outputScroll.animateScrollTo(
                outputScroll.maxValue
            )
        }
        val focusRequester = remember { FocusRequester() }
        LaunchedEffect(mExpandedOpen, mInput.isEnabled) {
            if (mExpandedOpen && mInput.isEnabled) {
                try {
                    focusRequester.requestFocus()
                } catch (ignored: Exception) {
                }
            }
        }
        Column(Modifier.fillMaxSize()) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Image(
                    painter = painterResource(
                        R.drawable.ic_hex_logo
                    ),
                    contentDescription = null,
                    modifier = Modifier.size(30.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    "cSploit — Consola remota",
                    color = ComposeColor.White,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    "✕", color = ComposeColor.White,
                    fontSize = 19.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .size(42.dp)
                        .clickable { setExpanded(false) }
                        .padding(top = 8.dp)
                )
            }
            Spacer(Modifier.height(6.dp))
            Row(
                Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically
            ) {
                mSessions.forEach { session ->
                    val selected = session === mSelected
                    Row(
                        modifier = Modifier
                            .padding(end = 8.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(
                                if (selected)
                                    PluginColors.Phosphor
                                else PluginColors.ChipBg
                            )
                            .border(
                                1.dp, PluginColors.Border,
                                RoundedCornerShape(10.dp)
                            )
                            .clickable {
                                select(session, false)
                            }
                            .padding(
                                start = 11.dp, top = 6.dp,
                                end = 7.dp, bottom = 6.dp
                            ),
                        verticalAlignment =
                            Alignment.CenterVertically
                    ) {
                        Text(
                            sessionName(session) + "\n" +
                                sessionAddress(session),
                            color = if (selected)
                                PluginColors.OnPhosphor
                            else ComposeColor.White,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 2
                        )
                        Text(
                            "  ×",
                            color = if (selected)
                                PluginColors.OnPhosphor
                            else PluginColors.Muted,
                            fontSize = 16.sp,
                            modifier = Modifier
                                .clickable {
                                    confirmClose(session)
                                }
                                .padding(
                                    horizontal = 5.dp,
                                    vertical = 2.dp
                                )
                        )
                    }
                }
                Text(
                    "+", color = ComposeColor.White,
                    fontSize = 22.sp,
                    modifier = Modifier
                        .clickable { showNewConnection() }
                        .padding(
                            horizontal = 8.dp, vertical = 5.dp
                        )
                )
            }
            Spacer(Modifier.height(9.dp))
            Row(
                Modifier
                    .fillMaxWidth()
                    .weight(1f)
            ) {
                PluginCard(
                    modifier = Modifier
                        .width(138.dp)
                        .fillMaxHeight(),
                    contentPadding = 9.dp
                ) {
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment =
                            Alignment.CenterVertically
                    ) {
                        Text(
                            "Sesiones",
                            color = ComposeColor.White,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.weight(1f)
                        )
                        Text(
                            "+", color = ComposeColor.White,
                            fontSize = 21.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .size(34.dp)
                                .clickable {
                                    showNewConnection()
                                }
                                .padding(top = 3.dp)
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Column(
                        Modifier
                            .weight(1f)
                            .verticalScroll(
                                rememberScrollState()
                            )
                    ) {
                        mSessions.forEach { session ->
                            SessionRow(session, compact = true)
                            Spacer(Modifier.height(6.dp))
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    OutlineButton(
                        text = "⊕ Nueva sesión",
                        onClick = { showNewConnection() },
                        modifier = Modifier.fillMaxWidth(),
                        height = 46.dp
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(PluginColors.ChipBg)
                            .border(
                                1.dp, PluginColors.Border,
                                RoundedCornerShape(10.dp)
                            )
                            .padding(9.dp),
                        verticalAlignment =
                            Alignment.CenterVertically
                    ) {
                        Image(
                            painter = painterResource(
                                R.drawable.ic_hex_shield
                            ),
                            contentDescription = null,
                            modifier = Modifier
                                .size(26.dp)
                                .padding(3.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Column(Modifier.weight(1f)) {
                            StateText(
                                mSecurityTitle,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                maxLines = 2
                            )
                            StateText(
                                mSecurityDetail,
                                color = PluginColors.Muted,
                                fontSize = 10.sp,
                                maxLines = 2
                            )
                        }
                    }
                }
                Spacer(Modifier.width(9.dp))
                PluginCard(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                    contentPadding = 10.dp
                ) {
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment =
                            Alignment.CenterVertically
                    ) {
                        StateText(
                            mPrompt, fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 1,
                            modifier = Modifier.weight(1f)
                        )
                        StateText(
                            mConnected,
                            color = PluginColors.Phosphor,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1
                        )
                        Spacer(Modifier.width(6.dp))
                        StateChip(mTypeChip)
                        Text(
                            "⧉", color = ComposeColor.White,
                            fontSize = 17.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .size(34.dp)
                                .clickable { onCopyClick() }
                                .padding(top = 5.dp)
                        )
                        Text(
                            "⚙", color = ComposeColor.White,
                            fontSize = 17.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .size(34.dp)
                                .clickable {
                                    showConsoleOptions()
                                }
                                .padding(top = 5.dp)
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .background(
                                ComposeColor(0xFF010503)
                            )
                            .verticalScroll(outputScroll)
                            .padding(9.dp)
                    ) {
                        SelectionContainer {
                            Text(
                                outputText,
                                color = ComposeColor(0xFFD7FFDE),
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .height(50.dp),
                        verticalAlignment =
                            Alignment.CenterVertically
                    ) {
                        Text(
                            ">_",
                            color = PluginColors.Phosphor,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace
                        )
                        Spacer(Modifier.width(6.dp))
                        Box(
                            Modifier
                                .weight(1f)
                                .focusRequester(focusRequester)
                        ) {
                            PluginTextField(
                                state = mInput,
                                hint = mInput.hint,
                                height = 50.dp,
                                fontSize = 13.sp,
                                imeAction = ImeAction.Send,
                                onImeAction = { sendCommand() },
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                        Spacer(Modifier.width(6.dp))
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(10.dp))
                                .background(PluginColors.ChipBg)
                                .border(
                                    1.dp, PluginColors.Border,
                                    RoundedCornerShape(10.dp)
                                )
                                .padding(
                                    horizontal = 8.dp,
                                    vertical = 5.dp
                                )
                        ) {
                            Text(
                                "Enter ↵",
                                color = PluginColors.Muted,
                                fontSize = 11.sp
                            )
                        }
                        Spacer(Modifier.width(6.dp))
                        Box(
                            modifier = Modifier
                                .size(46.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(
                                    Brush.horizontalGradient(
                                        listOf(
                                            PluginColors
                                                .PhosphorBright,
                                            PluginColors
                                                .PhosphorEnd
                                        )
                                    )
                                )
                                .clickable { sendCommand() },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                "➤",
                                color = PluginColors.OnPhosphor,
                                fontSize = 19.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(9.dp))
            Row(Modifier.fillMaxWidth()) {
                SessionStat(
                    "◷ Duración", mStatDuration,
                    PluginColors.Phosphor, 16,
                    Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                SessionStat(
                    "▤ Comandos", mStatCommands,
                    ComposeColor.White, 13,
                    Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                SessionStat(
                    "⇩ Salida", mStatOutput,
                    ComposeColor.White, 13,
                    Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                SessionStat(
                    "● Estado", mStatState,
                    PluginColors.Phosphor, 13,
                    Modifier.weight(1f)
                )
            }
        }
    }

    @Composable
    private fun SessionStat(
        label: String,
        value: ComposeTextState,
        valueColor: ComposeColor,
        valueSize: Int,
        modifier: Modifier = Modifier
    ) {
        PluginCard(modifier = modifier, contentPadding = 10.dp) {
            Text(
                label, color = ComposeColor.White,
                fontSize = 12.sp, maxLines = 1
            )
            StateText(
                value, color = valueColor,
                fontSize = valueSize.sp,
                fontWeight = FontWeight.Bold, maxLines = 1
            )
        }
    }

    private fun showTypeFilter() {
        val types: MutableSet<String> = HashSet()
        for (session in allSessions())
            types.add(sessionType(session))
        val options = ArrayList<String>()
        options.add("Todos")
        options.addAll(types)
        ListChoiceDialog(
            "Filtrar por tipo",
            options.toTypedArray<String>(), this,
            object : ChoiceDialog.ChoiceDialogListener {
                override fun onChoice(choice: Int) {
                    if (choice < 0 ||
                        choice >= options.size
                    )
                        return
                    mFilterType = if (choice == 0) null
                        else options.get(choice)
                    renderAll()
                }
            }
        ).show()
    }

    private fun showConsoleOptions() {
        val options = arrayOf(
            "Limpiar salida", "Descripción de la sesión",
            "Cerrar sesión", "Volver a sesiones"
        )
        ListChoiceDialog(
            "Consola remota", options, this,
            object : ChoiceDialog.ChoiceDialogListener {
                override fun onChoice(choice: Int) {
                    if (choice == 0 && mSelected != null) {
                        mOutputs.remove(
                            sessionKey(mSelected!!)
                        )
                        renderExpanded(allSessions())
                    } else if (choice == 1 &&
                        mSelected != null
                    ) {
                        showSessionOptions(mSelected!!)
                    } else if (choice == 2 &&
                        mSelected != null
                    ) {
                        confirmClose(mSelected)
                    } else if (choice == 3) {
                        setExpanded(false)
                    }
                }
            }
        ).show()
    }

    override fun onRpcChange(client: RPCClient?) {
        if (this !== UIThread) {
            UIThread!!.onRpcChange(client)
            return
        }
        refreshSessions()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (mExpandedOpen)
            setExpanded(false)
        else
            super.onBackPressed()
    }

    override fun onDestroy() {
        mTicker.removeCallbacks(mTick)
        super.onDestroy()
    }
}
