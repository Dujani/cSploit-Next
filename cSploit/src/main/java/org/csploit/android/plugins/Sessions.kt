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
import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.KeyEvent
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.csploit.android.R
import org.csploit.android.core.AppLog
import org.csploit.android.core.Plugin
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.gui.LiveLog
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
    R.layout.plugin_sessions_layout,
    R.drawable.ic_hex_sessions
) {

    private var mStatus: TextView? = null
    private var mProgress: ProgressBar? = null
    private var mLog: LiveLog? = null
    private var mSearch: EditText? = null
    private var mHeroIcon: ImageView? = null
    private var mHeroName: TextView? = null
    private var mHeroDetail: TextView? = null
    private var mHeroChip: TextView? = null
    private var mHeroDuration: TextView? = null
    private var mCount: TextView? = null
    private var mSeeAll: TextView? = null
    private var mEmpty: TextView? = null
    private var mRows: LinearLayout? = null
    private var mListScroll: View? = null
    private var mExpanded: View? = null
    private var mTabs: LinearLayout? = null
    private var mSideRows: LinearLayout? = null
    private var mPrompt: TextView? = null
    private var mConnected: TextView? = null
    private var mTypeChip: TextView? = null
    private var mOutput: TextView? = null
    private var mOutputScroll: ScrollView? = null
    private var mInput: EditText? = null
    private var mSecurityTitle: TextView? = null
    private var mSecurityDetail: TextView? = null
    private var mStatDuration: TextView? = null
    private var mStatCommands: TextView? = null
    private var mStatOutput: TextView? = null
    private var mStatState: TextView? = null

    private var mSelected: Session? = null
    private var mShowAll: Boolean = false
    private var mExpandedOpen: Boolean = false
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
                if (mStatus != null)
                    mStatus!!.setText(text)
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
        val query = if (mSearch == null) ""
            else mSearch!!.getText().toString().trim()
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
        if (mSelected != null && !all.contains(mSelected))
            mSelected = null
        if (mSelected == null && !all.isEmpty())
            mSelected = all.get(0)
        renderHero(all)
        renderRows(all)
        renderExpanded(all)
    }

    private fun renderHero(all: MutableList<Session>) {
        if (mCount != null)
            mCount!!.setText(all.size.toString())
        if (mSelected == null) {
            val target: Target? = System.getCurrentTarget()
            if (mHeroName != null)
                mHeroName!!.setText(
                    if (target == null)
                        "Sin objetivo" else target.toString()
                )
            if (mHeroDetail != null)
                mHeroDetail!!.setText(
                    if (target == null)
                        "Elige un dispositivo"
                    else
                        target.getCommandLineRepresentation() +
                            " • Sin sesiones"
                )
            if (mHeroChip != null) {
                mHeroChip!!.setText("Sin sesión")
                mHeroChip!!.setBackgroundResource(
                    R.drawable.bg_chip_closed_ui
                )
                mHeroChip!!.setTextColor(0xFFB9D8C0.toInt())
            }
            if (mHeroDuration != null)
                mHeroDuration!!.setText("00:00:00")
            if (mHeroIcon != null && target != null)
                mHeroIcon!!.setImageResource(
                    target.getDrawableResourceId()
                )
            return
        }
        if (mHeroIcon != null)
            mHeroIcon!!.setImageResource(sessionIcon(mSelected!!))
        if (mHeroName != null)
            mHeroName!!.setText(sessionName(mSelected!!))
        if (mHeroDetail != null)
            mHeroDetail!!.setText(
                sessionAddress(mSelected!!) +
                    " • " + sessionType(mSelected!!)
            )
        if (mHeroChip != null) {
            val active = mSelected!!.isRunning()
            mHeroChip!!.setText(
                if (active)
                    "● Sesión activa" else "● Finalizada"
            )
            mHeroChip!!.setBackgroundResource(
                if (active)
                    R.drawable.bg_chip_open_ui
                else
                    R.drawable.bg_chip_closed_ui
            )
            mHeroChip!!.setTextColor(
                if (active)
                    0xFF39FF6A.toInt() else 0xFFB9D8C0.toInt()
            )
        }
        if (mHeroDuration != null)
            mHeroDuration!!.setText(durationText(mSelected!!))
    }

    private fun sessionRow(session: Session, compact: Boolean): View {
        val row = LayoutInflater.from(this).inflate(
            R.layout.plugin_sessions_list_item, null as ViewGroup?, false
        )
        row.findViewById<ImageView>(R.id.itemIcon)
            .setImageResource(sessionIcon(session))
        row.findViewById<TextView>(R.id.itemTitle)
            .setText(sessionName(session))
        row.findViewById<TextView>(R.id.itemDescription)
            .setText(
                if (compact) sessionAddress(session)
                else sessionAddress(session) + " • " +
                    sessionType(session)
            )
        val detail =
            row.findViewById<TextView>(R.id.itemDetail)
        var info: String? = session.getInfo()
        if (info == null || info.trim().isEmpty())
            info = session.getDescription()
        detail.setText(if (info == null) "" else info.trim())
        detail.setVisibility(
            if (compact || info == null ||
                info.trim().isEmpty()
            )
                View.GONE else View.VISIBLE
        )
        val state =
            row.findViewById<TextView>(R.id.itemState)
        val active = session.isRunning()
        state.setText(if (active) "● Activa" else "● Finalizada")
        state.setBackgroundResource(
            if (active)
                R.drawable.bg_chip_open_ui
            else
                R.drawable.bg_chip_closed_ui
        )
        state.setTextColor(
            if (active) 0xFF39FF6A.toInt() else 0xFFB9D8C0.toInt()
        )
        row.findViewById<TextView>(R.id.itemDuration)
            .setText(durationText(session))
        if (session === mSelected)
            row.setBackgroundResource(
                R.drawable.bg_design04_card
            )
        row.setOnClickListener(object : View.OnClickListener {
            override fun onClick(v: View) {
                select(session, true)
            }
        })
        row.setOnLongClickListener(object : View.OnLongClickListener {
            override fun onLongClick(v: View): Boolean {
                showSessionOptions(session)
                return true
            }
        })
        return row
    }

    private fun renderRows(all: MutableList<Session>) {
        if (mRows == null)
            return
        mRows!!.removeAllViews()
        val visible = ArrayList<Session>()
        for (session in all)
            if (matchesSearch(session))
                visible.add(session)
        val limit = if (mShowAll) visible.size
            else Math.min(4, visible.size)
        for (i in 0 until limit)
            mRows!!.addView(sessionRow(visible.get(i), false))
        if (mSeeAll != null)
            mSeeAll!!.setText(
                if (visible.size > 4)
                    (if (mShowAll) "Ver menos" else "Ver todas")
                else
                    ""
            )
        if (mEmpty != null) {
            mEmpty!!.setVisibility(
                if (visible.isEmpty())
                    View.VISIBLE else View.GONE
            )
            mEmpty!!.setText(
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
        if (mTabs != null) {
            mTabs!!.removeAllViews()
            for (session in all) {
                val tab = LinearLayout(this)
                tab.setOrientation(LinearLayout.HORIZONTAL)
                tab.setGravity(Gravity.CENTER_VERTICAL)
                val selected = session === mSelected
                tab.setBackgroundResource(
                    if (selected)
                        R.drawable.bg_chip_filter_selected_ui
                    else
                        R.drawable.bg_design04_chip
                )
                tab.setPadding(22, 12, 14, 12)
                val params =
                    LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams
                            .WRAP_CONTENT,
                        LinearLayout.LayoutParams
                            .WRAP_CONTENT
                    )
                params.rightMargin = 16
                tab.setLayoutParams(params)
                val label = TextView(this)
                label.setText(
                    sessionName(session) + "\n" +
                        sessionAddress(session)
                )
                label.setTextColor(
                    if (selected)
                        0xFF031507.toInt() else 0xFFFFFFFF.toInt()
                )
                label.setTextSize(12f)
                label.setTypeface(
                    null,
                    Typeface.BOLD
                )
                tab.addView(label)
                val close = TextView(this)
                close.setText("  ×")
                close.setTextColor(
                    if (selected)
                        0xFF031507.toInt() else 0xFFB9D8C0.toInt()
                )
                close.setTextSize(16f)
                close.setPadding(10, 4, 6, 4)
                close.setOnClickListener(
                    object : View.OnClickListener {
                        override fun onClick(v: View) {
                            confirmClose(session)
                        }
                    }
                )
                tab.addView(close)
                tab.setOnClickListener(object : View.OnClickListener {
                    override fun onClick(v: View) {
                        select(session, false)
                    }
                })
                mTabs!!.addView(tab)
            }
            val add = TextView(this)
            add.setText("+")
            add.setTextColor(0xFFFFFFFF.toInt())
            add.setTextSize(22f)
            add.setGravity(Gravity.CENTER)
            add.setPadding(16, 10, 16, 10)
            add.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    showNewConnection()
                }
            })
            mTabs!!.addView(add)
        }
        if (mSideRows != null) {
            mSideRows!!.removeAllViews()
            for (session in all)
                mSideRows!!.addView(sessionRow(session, true))
        }
        if (mSelected == null) {
            if (mPrompt != null)
                mPrompt!!.setText("Sin sesión seleccionada")
            if (mConnected != null) {
                mConnected!!.setText("● Sin conexión")
                mConnected!!.setTextColor(0xFFB9D8C0.toInt())
            }
            if (mOutput != null)
                mOutput!!.setText(
                    "No hay sesiones abiertas de " +
                        "Metasploit.\nEjecuta antes un exploit " +
                        "desde Vulnerabilidades o comprueba " +
                        "que msfrpcd está activo " +
                        "(core + root/daemon)."
                )
            updateStats()
            return
        }
        if (mPrompt != null)
            mPrompt!!.setText(promptOf(mSelected!!))
        val connected = mSelected!!.isRunning() &&
            System.getMsfRpc() != null
        if (mConnected != null) {
            mConnected!!.setText(
                if (connected)
                    "● Conectado" else "● Sin conexión"
            )
            mConnected!!.setTextColor(
                if (connected)
                    0xFF39FF6A.toInt() else 0xFFFFB020.toInt()
            )
        }
        if (mTypeChip != null)
            mTypeChip!!.setText(
                sessionType(mSelected!!) +
                    (if (mSelected!!.getPort() > 0)
                        " :" + mSelected!!.getPort() else "")
            )
        if (mSecurityTitle != null) {
            val type = sessionType(mSelected!!)
                .lowercase(Locale.ROOT)
            mSecurityTitle!!.setText(
                if (type.contains("ssh"))
                    "Conexión cifrada SSH"
                else
                    "Sesión Metasploit"
            )
        }
        if (mSecurityDetail != null)
            mSecurityDetail!!.setText(
                if (System.getMsfRpc() != null)
                    "msfrpcd · " + sessionType(mSelected!!)
                else
                    "Sin RPC · core/root"
            )
        if (mOutput != null)
            mOutput!!.setText(outputOf(mSelected!!).toString())
        if (mInput != null) {
            mInput!!.setEnabled(
                mSelected!!.haveShell() &&
                    connected
            )
            mInput!!.setHint(
                if (mSelected!!.haveShell())
                    "Escribe un comando…"
                else
                    "Sesión sin shell"
            )
        }
        updateStats()
        scrollOutput()
    }

    private fun updateStats() {
        if (mSelected == null) {
            if (mStatDuration != null)
                mStatDuration!!.setText("00:00:00")
            if (mStatCommands != null)
                mStatCommands!!.setText("0 ejecutados")
            if (mStatOutput != null)
                mStatOutput!!.setText("0 B")
            if (mStatState != null)
                mStatState!!.setText("Sin sesión")
            return
        }
        val key = sessionKey(mSelected!!)
        val commands: Int? = mCommandCounts.get(key)
        val output: StringBuilder? = mOutputs.get(key)
        val bytes = if (output == null) 0
            else output.toString().toByteArray(
                StandardCharsets.UTF_8
            ).size
        if (mStatDuration != null)
            mStatDuration!!.setText(durationText(mSelected!!))
        if (mStatCommands != null)
            mStatCommands!!.setText(
                (if (commands == null)
                    0 else commands).toString() + " ejecutados"
            )
        if (mStatOutput != null)
            mStatOutput!!.setText(
                if (bytes < 1024)
                    bytes.toString() + " B"
                else
                    String.format(
                        Locale.ROOT, "%.1f KB",
                        bytes / 1024f
                    )
            )
        if (mStatState != null)
            mStatState!!.setText(
                if (mSelected!!.isRunning())
                    "Sesión activa" else "Finalizada"
            )
    }

    private fun updateDurations() {
        if (mSelected != null) {
            if (mHeroDuration != null)
                mHeroDuration!!.setText(durationText(mSelected!!))
            if (mStatDuration != null)
                mStatDuration!!.setText(durationText(mSelected!!))
        }
    }

    private fun scrollOutput() {
        if (mOutputScroll != null)
            mOutputScroll!!.post(object : Runnable {
                override fun run() {
                    mOutputScroll!!.fullScroll(View.FOCUS_DOWN)
                }
            })
    }

    private fun setExpanded(open: Boolean) {
        mExpandedOpen = open
        if (mListScroll != null)
            mListScroll!!.setVisibility(
                if (open)
                    View.GONE else View.VISIBLE
            )
        if (mExpanded != null)
            mExpanded!!.setVisibility(
                if (open)
                    View.VISIBLE else View.GONE
            )
        if (open) {
            renderAll()
            if (mInput != null && mInput!!.isEnabled())
                mInput!!.requestFocus()
        }
    }

    private fun appendOutput(session: Session, text: String?) {
        outputOf(session).append(text)
        runOnUiThread(object : Runnable {
            override fun run() {
                if (session === mSelected && mOutput != null) {
                    mOutput!!.setText(
                        outputOf(session).toString()
                    )
                    scrollOutput()
                }
                updateStats()
            }
        })
    }

    private fun sendCommand() {
        if (mSelected == null || mInput == null)
            return
        val session = mSelected!!
        val command = mInput!!.getText().toString().trim()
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
        mInput!!.setText("")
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
        if (mProgress != null)
            mProgress!!.setVisibility(View.VISIBLE)
        Thread(object : Runnable {
            override fun run() {
                System.getMsfRpc()!!.updateSessions()
                runOnUiThread(object : Runnable {
                    override fun run() {
                        if (isFinishing() || isDestroyed())
                            return
                        if (mProgress != null)
                            mProgress!!.setVisibility(
                                View.INVISIBLE
                            )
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

    private fun bindClick(id: Int, action: Runnable) {
        val view: View? = findViewById(id)
        if (view != null)
            view.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    action.run()
                }
            })
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        UIThread = this

        mStatus = findViewById(R.id.sessionsStatus)
        mProgress = findViewById(R.id.sessionsProgress)
        mSearch = findViewById(R.id.sessionsSearch)
        mHeroIcon = findViewById(R.id.sessionsHeroIcon)
        mHeroName = findViewById(R.id.sessionsHeroName)
        mHeroDetail = findViewById(R.id.sessionsHeroDetail)
        mHeroChip = findViewById(R.id.sessionsHeroChip)
        mHeroDuration =
            findViewById(R.id.sessionsHeroDuration)
        mCount = findViewById(R.id.sessionsCount)
        mSeeAll = findViewById(R.id.sessionsSeeAll)
        mEmpty = findViewById(R.id.sessionsEmpty)
        mRows = findViewById(R.id.sessionsRows)
        mListScroll = findViewById(R.id.sessionsListScroll)
        mExpanded = findViewById(R.id.sessionsExpanded)
        mTabs = findViewById(R.id.sessionsTabs)
        mSideRows = findViewById(R.id.sessionsSideRows)
        mPrompt = findViewById(R.id.sessionsPrompt)
        mConnected = findViewById(R.id.sessionsConnected)
        mTypeChip = findViewById(R.id.sessionsTypeChip)
        mOutput = findViewById(R.id.sessionsOutput)
        mOutputScroll =
            findViewById(R.id.sessionsOutputScroll)
        mInput = findViewById(R.id.sessionsInput)
        mSecurityTitle =
            findViewById(R.id.sessionsSecurityTitle)
        mSecurityDetail =
            findViewById(R.id.sessionsSecurityDetail)
        mStatDuration =
            findViewById(R.id.sessionsStatDuration)
        mStatCommands =
            findViewById(R.id.sessionsStatCommands)
        mStatOutput = findViewById(R.id.sessionsStatOutput)
        mStatState = findViewById(R.id.sessionsStatState)
        mLog = LiveLog(this)

        BottomNav.setup(
            this,
            findViewById<View>(R.id.sessionsRoot),
            BottomNav.TOOLS,
            null
        )

        bindClick(
            R.id.sessionsFilter,
            object : Runnable {
                override fun run() {
                    showTypeFilter()
                }
            }
        )
        bindClick(
            R.id.sessionsOpenConsole,
            object : Runnable {
                override fun run() {
                    if (mSelected == null) {
                        Toast.makeText(
                            this@Sessions,
                            R.string
                                .no_opened_sessions,
                            Toast.LENGTH_LONG
                        ).show()
                        refreshSessions()
                    } else {
                        setExpanded(true)
                    }
                }
            }
        )
        bindClick(
            R.id.sessionsClose,
            object : Runnable {
                override fun run() {
                    confirmClose(mSelected)
                }
            }
        )
        bindClick(
            R.id.sessionsSeeAll,
            object : Runnable {
                override fun run() {
                    mShowAll = !mShowAll
                    renderAll()
                }
            }
        )
        bindClick(
            R.id.sessionsNewConnection,
            object : Runnable {
                override fun run() {
                    showNewConnection()
                }
            }
        )
        bindClick(
            R.id.sessionsAdd,
            object : Runnable {
                override fun run() {
                    showNewConnection()
                }
            }
        )
        bindClick(
            R.id.sessionsAddExpanded,
            object : Runnable {
                override fun run() {
                    showNewConnection()
                }
            }
        )
        bindClick(
            R.id.sessionsNewSession,
            object : Runnable {
                override fun run() {
                    showNewConnection()
                }
            }
        )
        bindClick(
            R.id.sessionsMenu,
            object : Runnable {
                override fun run() {
                    if (mSelected != null)
                        showSessionOptions(mSelected!!)
                    else
                        showNewConnection()
                }
            }
        )
        bindClick(
            R.id.sessionsBack,
            object : Runnable {
                override fun run() {
                    onBackPressed()
                }
            }
        )
        bindClick(
            R.id.sessionsCollapse,
            object : Runnable {
                override fun run() {
                    setExpanded(false)
                }
            }
        )
        bindClick(
            R.id.sessionsConsoleMenu,
            object : Runnable {
                override fun run() {
                    showConsoleOptions()
                }
            }
        )
        bindClick(
            R.id.sessionsCopy,
            object : Runnable {
                override fun run() {
                    val clipboard = getSystemService(
                        Context.CLIPBOARD_SERVICE
                    ) as ClipboardManager?
                    if (clipboard != null && mOutput != null) {
                        clipboard.setPrimaryClip(
                            ClipData.newPlainText(
                                "Consola remota",
                                mOutput!!.getText()
                            )
                        )
                        Toast.makeText(
                            this@Sessions,
                            "Salida copiada",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                }
            }
        )
        bindClick(
            R.id.sessionsSend,
            object : Runnable {
                override fun run() {
                    sendCommand()
                }
            }
        )

        if (mSearch != null)
            mSearch!!.addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?,
                    start: Int,
                    count: Int,
                    after: Int
                ) {
                }

                override fun onTextChanged(
                    s: CharSequence?,
                    start: Int,
                    before: Int,
                    count: Int
                ) {
                    renderAll()
                }

                override fun afterTextChanged(
                    s: Editable?
                ) {
                }
            })

        if (mInput != null) {
            mInput!!.setOnEditorActionListener(
                object : TextView.OnEditorActionListener {
                    override fun onEditorAction(
                        v: TextView?,
                        actionId: Int,
                        event: KeyEvent?
                    ): Boolean {
                        if (actionId ==
                            EditorInfo.IME_ACTION_SEND ||
                            actionId ==
                            EditorInfo.IME_ACTION_DONE
                        ) {
                            sendCommand()
                            return true
                        }
                        return false
                    }
                }
            )
            mInput!!.setOnKeyListener(object : View.OnKeyListener {
                override fun onKey(
                    v: View?,
                    keyCode: Int,
                    event: KeyEvent?
                ): Boolean {
                    if (keyCode == KeyEvent.KEYCODE_ENTER &&
                        event!!.getAction() ==
                        KeyEvent.ACTION_DOWN
                    ) {
                        sendCommand()
                        return true
                    }
                    return false
                }
            })
        }

        renderAll()
        refreshSessions()
        mTicker.postDelayed(mTick, 1000L)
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
