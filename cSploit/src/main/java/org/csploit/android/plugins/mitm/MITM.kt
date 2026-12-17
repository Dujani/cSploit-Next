/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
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
package org.csploit.android.plugins.mitm

import android.annotation.TargetApi
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.AsyncTask
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore.MediaColumns
import android.widget.Toast
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import org.csploit.android.ActionActivity
import org.csploit.android.MainActivity
import org.csploit.android.R
import org.csploit.android.SettingsUiActivity
import org.csploit.android.WifiScannerActivity
import org.csploit.android.core.AppLog
import org.csploit.android.SettingsActivity
import org.csploit.android.SettingsFragment
import org.csploit.android.core.Child
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.core.Plugin
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.gui.dialogs.ChoiceDialog
import org.csploit.android.gui.dialogs.ChoiceDialog.ChoiceDialogListener
import org.csploit.android.gui.dialogs.ConfirmDialog
import org.csploit.android.gui.dialogs.ConfirmDialog.ConfirmDialogListener
import org.csploit.android.gui.dialogs.CustomFilterDialog
import org.csploit.android.gui.dialogs.CustomFilterDialog.CustomFilterDialogListener
import org.csploit.android.gui.dialogs.ErrorDialog
import org.csploit.android.gui.dialogs.FinishDialog
import org.csploit.android.gui.dialogs.InputDialog
import org.csploit.android.gui.dialogs.InputDialog.InputDialogListener
import org.csploit.android.gui.dialogs.RedirectionDialog
import org.csploit.android.gui.dialogs.RedirectionDialog.RedirectionDialogListener
import org.csploit.android.net.Network
import org.csploit.android.net.Target
import org.csploit.android.net.http.proxy.Proxy
import org.csploit.android.net.http.proxy.Proxy.ProxyFilter
import org.csploit.android.plugins.mitm.SpoofSession.OnSessionReadyListener
import org.csploit.android.plugins.mitm.hijacker.Hijacker
import org.csploit.android.tools.ArpSpoof
import java.io.BufferedReader
import java.io.FileReader
import java.net.URL
import java.util.ArrayList
import java.util.regex.Pattern
import java.util.regex.PatternSyntaxException

/**
 * Sesión MitM (diseño 04), migrada a Compose puro: cabecera,
 * héroe con objetivo y estado real de la sesión, puertos
 * reales del proxy/servidor/HTTPS, acciones existentes,
 * registro en vivo y barra inferior. Sin layout XML: el
 * plugin declara [Plugin.NO_LAYOUT] y dibuja en
 * [ComposeContent].
 */
open class MITM : Plugin(
    R.string.mitm,
    R.string.mitm_desc,
    arrayOf(Target.Type.ENDPOINT, Target.Type.NETWORK),
    NO_LAYOUT,
    R.drawable.ic_hex_mitm
) {

    private val mActions = mutableStateListOf<Action>()
    private var mImagePicker: Intent? = null
    private var mScriptPicker: Intent? = null
    private var mCurrentActivity: MutableState<Boolean>? = null
    private var mSpoofSession: SpoofSession? = null
    private var mConnectionKillerProcess: Child? = null
    private var mRunningActionName: String? by mutableStateOf(null)
    private var headerSubtitle by mutableStateOf("MitM")
    private var targetName by mutableStateOf("Sin objetivo")
    private var targetDetail by mutableStateOf(
        "Elige un objetivo en Dispositivos"
    )
    private var sessionRunning by mutableStateOf(false)
    private var headerTick by mutableIntStateOf(0)
    private val logLines = mutableStateListOf<String>()

    override fun hasComposeContent(): Boolean = true

    // Su cabecera Compose ya trae volver: no duplicarlo.
    override fun hasOwnComposeBack(): Boolean = true

    /** Registro en vivo (antes LiveLog sobre el layout). */
    private fun log(message: String?) {
        if (message == null)
            return
        val stamp = java.text.SimpleDateFormat(
            "HH:mm:ss", java.util.Locale.ROOT
        ).format(java.util.Date())
        runOnUiThread {
            if (logLines.size >= 300) {
                val half = logLines.size / 2
                repeat(half) { logLines.removeAt(0) }
            }
            logLines.add("[" + stamp + "] " + message)
        }
    }

    internal class Action(
        @JvmField var name: String?,
        @JvmField var description: String?,
        @JvmField var resourceId: Int,
        @JvmField var listener: ((Action) -> Unit)?,
        @JvmField var enabler: ActionEnabler?
    ) {
        /** Indicador de actividad de esta acción (antes ProgressBar). */
        val runningState: MutableState<Boolean> = mutableStateOf(false)

        constructor(
            name: String?,
            description: String?,
            listener: ((Action) -> Unit)?
        ) : this(name, description, R.drawable.ic_hex_plugin, listener, null)

        interface ActionEnabler {
            fun isEnabled(): Boolean
        }
    }

    private fun isSessionRunning(): Boolean {
        if (mSpoofSession != null || mConnectionKillerProcess != null)
            return true
        return mActions.any { it.runningState.value }
    }

    private fun syncRunningAction() {
        val running = mActions.firstOrNull { it.runningState.value }
        if (running != null)
            mRunningActionName = running.name
        else if (!isSessionRunning())
            mRunningActionName = null
    }

    /** Cabecera de la sesion con objetivo, red y estado reales. */
    private fun refreshSessionHeader() {
        syncRunningAction()
        val target: Target? = System.getCurrentTarget()
        val network: Network? = System.getNetwork()
        var networkLabel = ""
        if (network != null) {
            val ssid: String? = network.getSSID()
            networkLabel = if (ssid != null && !ssid.isEmpty())
                ssid else network.getNetworkRepresentation()
        }
        headerSubtitle = if (networkLabel.isEmpty())
            "MitM" else networkLabel + " · MitM"
        targetName = if (target == null) "Sin objetivo"
        else target.toString()
        val detail: String
        if (target == null)
            detail = "Elige un objetivo en Dispositivos"
        else if (target.getType() == Target.Type.NETWORK)
            detail = "Red completa · " + target.getDisplayAddress()
        else if (network != null && network.haveGateway() &&
            network.getGatewayAddress() != null
        )
            detail = target.getDisplayAddress() + " · Puerta " +
                network.getGatewayAddress()!!.getHostAddress()
        else if (network != null && network.isTetheringEnabled())
            detail = target.getDisplayAddress() + " · Tethering activo"
        else
            detail = target.getDisplayAddress() + " · Sin puerta de enlace"
        targetDetail = detail
        sessionRunning = isSessionRunning()
        headerTick++
    }

    @Deprecated("Deprecated in Java")
    protected override fun onActivityResult(
        request: Int,
        result: Int,
        intent: Intent?
    ) {
        super.onActivityResult(request, result, intent)

        if (request == SELECT_PICTURE && result == RESULT_OK) {
            try {
                val uri: Uri? = intent!!.getData()
                var fileName: String? = null
                var mimeType: String? = null

                if (uri != null) {
                    val columns = arrayOf(MediaColumns.DATA)
                    val cursor = getContentResolver().query(
                        uri, columns, null, null, null
                    )
                    cursor!!.moveToFirst()

                    val index = cursor.getColumnIndex(MediaColumns.DATA)
                    if (index != -1) {
                        fileName = cursor.getString(index)
                    }

                    cursor.close()
                }

                if (fileName == null) {
                    setStoppedState()
                    ErrorDialog(
                        getString(R.string.error),
                        getString(R.string.error_filepath2), this@MITM
                    ).show()
                } else {
                    mimeType = System.getImageMimeType(fileName)
                    mSpoofSession = SpoofSession(true, true, fileName, mimeType)

                    if (mCurrentActivity != null)
                        mCurrentActivity!!.value = true

                    mSpoofSession!!.start(object : OnSessionReadyListener {
                        override fun onSessionReady() {
                            this@MITM.runOnUiThread(object : Runnable {
                                override fun run() {
                                    System.getProxy()!!.setFilter(
                                        object : Proxy.ProxyFilter {
                                            override fun onDataReceived(
                                                headers: String?,
                                                data: String?
                                            ): String? {
                                                var data = data
                                                val resource = System.getServer()!!
                                                    .getResourceURL()

                                                // handle img tags
                                                data = data!!.replace(
                                                    Regex(
                                                        "(?i)<img([^/]+)src=(['\"])[^'\"]+(['\"])"
                                                    ),
                                                    "<img$1src=$2" + resource + "$3"
                                                )

                                                // handle css background declarations
                                                data = data.replace(
                                                    Regex(
                                                        "(?i)background\\s*(:|-)\\s*url\\s*[\\(|:][^\\);]+\\)?.*"
                                                    ),
                                                    "background: url(" + resource + ")"
                                                )

                                                return data
                                            }
                                        }
                                    )

                                    Toast.makeText(
                                        this@MITM,
                                        getString(R.string.tap_again),
                                        Toast.LENGTH_LONG
                                    ).show()
                                }
                            })
                        }

                        override fun onError(error: String?, resId: Int) {
                            var error = error
                            error = if (error == null) getString(resId) else error
                            setSpoofErrorState(error)
                        }
                    })
                }
            } catch (e: Exception) {
                System.errorLogging(e)
            }
        } else if (request == SELECT_SCRIPT && result == RESULT_OK) {
            var fileName: String? = null

            if (intent != null && intent.getData() != null)
                fileName = intent.getData()!!.getPath()

            if (fileName == null) {
                ErrorDialog(
                    getString(R.string.error),
                    getString(R.string.error_filepath), this@MITM
                ).show()
            } else {
                try {
                    val buffer = StringBuffer()
                    val reader = BufferedReader(FileReader(fileName))
                    val buf = CharArray(1024)
                    var read = 0
                    var js = ""

                    while (true) {
                        read = reader.read(buf)
                        if (read == -1)
                            break
                        buffer.append(String(buf, 0, read))
                    }
                    reader.close()

                    js = buffer.toString().trim()

                    if (!js.startsWith("<script") && !js.startsWith("<SCRIPT"))
                        js = "<script type=\"text/javascript\">\n" + js +
                            "\n</script>\n"

                    mCurrentActivity!!.value = true

                    Toast.makeText(
                        this@MITM, getString(R.string.tap_again),
                        Toast.LENGTH_LONG
                    ).show()

                    val code = js
                    mSpoofSession = SpoofSession()
                    mSpoofSession!!.start(object : OnSessionReadyListener {
                        override fun onSessionReady() {
                            System.getProxy()!!.setFilter(object : Proxy.ProxyFilter {
                                override fun onDataReceived(
                                    headers: String?,
                                    data: String?
                                ): String? {
                                    return data!!.replace(
                                        Regex("(?i)</head>"),
                                        code + "</head>"
                                    )
                                }
                            })
                        }

                        override fun onError(error: String?, resId: Int) {
                            var error = error
                            error = if (error == null) getString(resId) else error
                            setSpoofErrorState(error)
                        }
                    })
                } catch (e: Exception) {
                    ErrorDialog(
                        getString(R.string.error),
                        getString(R.string.unexpected_file_error) + e.message,
                        this@MITM
                    ).show()
                }
            }
        } else if (request == SettingsFragment.SETTINGS_DONE) {
            CheckForOpenPortsTask().execute()
        }
    }

    open inner class CheckForOpenPortsTask : AsyncTask<Void, Void, Boolean>() {
        private var mMessage: String? = null

        @Deprecated("Deprecated in Java")
        protected override fun doInBackground(vararg dummy: Void): Boolean {
            /*
             * Check if needed ports are available, otherwise inform the user.
             */
            if (!System.isPortAvailable(System.HTTP_PROXY_PORT))
                mMessage = getString(R.string.the_port) +
                    System.HTTP_PROXY_PORT +
                    getString(R.string.error_proxy_port)
            else if (!System.isPortAvailable(System.HTTP_SERVER_PORT))
                mMessage = getString(R.string.the_port) +
                    System.HTTP_SERVER_PORT +
                    getString(R.string.error_mitm_port)
            else if (System.getSettings()
                    .getBoolean("PREF_HTTPS_REDIRECT", true) &&
                !System.isPortAvailable(System.HTTPS_REDIR_PORT)
            )
                mMessage = getString(R.string.the_port) +
                    System.HTTPS_REDIR_PORT +
                    getString(R.string.error_https_port)
            else
                mMessage = null

            return true
        }

        @Deprecated("Deprecated in Java")
        protected override fun onPostExecute(result: Boolean) {
            if (mMessage != null) {
                ConfirmDialog(
                    getString(R.string.warning), mMessage, this@MITM,
                    object : ConfirmDialogListener {
                        override fun onConfirm() {
                            startActivityForResult(
                                Intent(
                                    this@MITM, SettingsActivity::class.java
                                ), SettingsFragment.SETTINGS_DONE
                            )
                        }

                        override fun onCancel() {
                            FinishDialog(
                                getString(R.string.error),
                                getString(R.string.error_mitm_ports), this@MITM
                            ).show()
                        }
                    }
                ).show()
            }
        }
    }

    private fun setSpoofErrorState(error: String?) {
        this@MITM.runOnUiThread(object : Runnable {
            override fun run() {
                ErrorDialog(
                    getString(R.string.error), error, this@MITM
                ).show()
                log("Error de sesión: " + error)

                mCurrentActivity = null
                setStoppedState()
            }
        })
    }

    private fun setStoppedState() {
        val somethingIsRunning = isSessionRunning()

        if (somethingIsRunning) {
            Logger.debug("Stopping current jobs ...")

            if (mSpoofSession != null) {
                mSpoofSession!!.stop()
                mSpoofSession = null
            }
            // El boton de parada de la cabecera tambien debe matar el
            // cortador de conexiones y devolver el reenvio en
            // tethering, igual que tocar su accion otra vez.
            if (mConnectionKillerProcess != null) {
                mConnectionKillerProcess!!.kill(2)
                mConnectionKillerProcess = null
            }
            val network: Network? = System.getNetwork()
            if (network != null && !network.haveGateway() &&
                network.isTetheringEnabled()
            )
                System.setForwarding(true)

            for (action in mActions)
                action.runningState.value = false
            mRunningActionName = null
            log("Sesión detenida.")
        }
        refreshSessionHeader()
    }

    public override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        if (isDark) {
            setTheme(R.style.DarkTheme)
        } else {
            setTheme(R.style.AppTheme)
        }
        super.onCreate(savedInstanceState)

        CheckForOpenPortsTask().execute()

        mImagePicker = Intent(
            Intent.ACTION_PICK,
            android.provider.MediaStore.Images.Media.EXTERNAL_CONTENT_URI
        )
        mImagePicker!!.setType("image/*")
        mImagePicker!!.putExtra(Intent.EXTRA_LOCAL_ONLY, true)

        mScriptPicker = Intent()
        mScriptPicker!!.addCategory(Intent.CATEGORY_OPENABLE)
        mScriptPicker!!.setType("text/*")
        mScriptPicker!!.setAction(Intent.ACTION_GET_CONTENT)
        mScriptPicker!!.putExtra(Intent.EXTRA_LOCAL_ONLY, true)

        mActions.add(
            Action(
                getString(R.string.mitm_simple_sniff),
                getString(R.string.mitm_simple_sniff_desc),
                R.drawable.ic_hex_mitm_sniffer,
                actionListener@ { action ->
                        if (!System.checkNetworking(this@MITM))
                            return@actionListener

                        setStoppedState()

                        startActivity(
                            Intent(
                                this@MITM,
                                Sniffer::class.java
                            )
                        )
                        overridePendingTransition(
                            R.anim.fadeout, R.anim.fadein
                        )
                }, null
            )
        )

        mActions.add(
            Action(
                getString(R.string.mitm_password_sniff),
                getString(R.string.mitm_password_sniff_desc),
                R.drawable.ic_hex_mitm_passwords,
                actionListener@ { action ->
                        if (!System.checkNetworking(this@MITM))
                            return@actionListener

                        setStoppedState()

                        startActivity(
                            Intent(
                                this@MITM,
                                PasswordSniffer::class.java
                            )
                        )
                        overridePendingTransition(
                            R.anim.fadeout, R.anim.fadein
                        )
                }, null
            )
        )

        mActions.add(
            Action(
                getString(R.string.mitm_dns_spoofing),
                getString(R.string.mitm_dns_spoofing_desc),
                R.drawable.ic_hex_mitm_dns,
                actionListener@ { action ->
                        if (!System.checkNetworking(this@MITM))
                            return@actionListener

                        setStoppedState()

                        startActivity(
                            Intent(
                                this@MITM,
                                DNSSpoofing::class.java
                            )
                        )
                        overridePendingTransition(
                            R.anim.fadeout, R.anim.fadein
                        )
                }, null
            )
        )

        mActions.add(
            Action(
                getString(R.string.mitm_session_hijack),
                getString(R.string.mitm_session_hijack_desc),
                R.drawable.ic_hex_mitm_hijack,
                actionListener@ { action ->
                        if (!System.checkNetworking(this@MITM))
                            return@actionListener

                        setStoppedState()

                        startActivity(
                            Intent(
                                this@MITM,
                                Hijacker::class.java
                            )
                        )
                        overridePendingTransition(
                            R.anim.fadeout, R.anim.fadein
                        )
                }, null
            )
        )

        mActions.add(
            Action(
                getString(R.string.mitm_connection_kill),
                getString(R.string.mitm_connection_kill_desc),
                R.drawable.ic_hex_mitm_kill,
                actionListener@ { action ->
                        if (!System.checkNetworking(this@MITM))
                            return@actionListener

                        val activity = action.runningState

                        if (!activity.value) {
                            if (System.getCurrentTarget()!!.getType() !=
                                Target.Type.ENDPOINT
                            ) {
                                ErrorDialog(
                                    getString(R.string.error),
                                    getString(
                                        R.string.mitm_connection_kill_error
                                    ), this@MITM
                                ).show()
                            } else if (!System.getNetwork()!!.haveGateway() &&
                                !System.getNetwork()!!.isTetheringEnabled()
                            ) {
                                ErrorDialog(
                                    getString(R.string.error),
                                    "Connection killer requires a gateway or active Tethering",
                                    this@MITM
                                ).show()
                            } else {
                                setStoppedState()

                                try {
                                    if (System.getNetwork()!!.haveGateway()) {
                                        mConnectionKillerProcess =
                                            System.getTools().arpSpoof.spoof(
                                                System.getCurrentTarget()!!,
                                                object :
                                                    ArpSpoof.ArpSpoofReceiver() {

                                                    override fun onStart(
                                                        cmd: String?
                                                    ) {
                                                        super.onStart(cmd)
                                                        System.setForwarding(false)
                                                    }

                                                    override fun onError(
                                                        line: String?
                                                    ) {
                                                        this@MITM.runOnUiThread(
                                                            object : Runnable {
                                                                override fun run() {
                                                                    Toast.makeText(
                                                                        this@MITM,
                                                                        "arpspoof error",
                                                                        Toast.LENGTH_LONG
                                                                    ).show()
                                                                    activity.value = false
                                                                    mConnectionKillerProcess =
                                                                        null
                                                                    mRunningActionName =
                                                                        null
                                                                    refreshSessionHeader()
                                                                }
                                                            }
                                                        )
                                                    }
                                                }
                                            )
                                    } else {
                                        mConnectionKillerProcess = null
                                        System.setForwarding(false)
                                    }

                                    activity.value = true
                                    mRunningActionName = action.name
                                    refreshSessionHeader()

                                    Toast.makeText(
                                        this@MITM,
                                        getString(R.string.tap_again),
                                        Toast.LENGTH_LONG
                                    ).show()
                                } catch (
                                    e: ChildManager.ChildNotStartedException
                                ) {
                                    Toast.makeText(
                                        this@MITM,
                                        getString(R.string.child_not_started),
                                        Toast.LENGTH_LONG
                                    ).show()
                                }
                            }
                        } else {
                            if (mConnectionKillerProcess != null) {
                                mConnectionKillerProcess!!.kill(2)
                                mConnectionKillerProcess = null
                            }

                            if (!System.getNetwork()!!.haveGateway() &&
                                System.getNetwork()!!.isTetheringEnabled()
                            ) {
                                System.setForwarding(true)
                            }

                            activity.value = false
                        }
                }, object : Action.ActionEnabler {
                    override fun isEnabled(): Boolean {
                        val network: Network? = System.getNetwork()
                        return network != null && (network.haveGateway() ||
                            network.isTetheringEnabled())
                    }
                }
            )
        )

        mActions.add(
            Action(
                getString(R.string.mitm_redirect),
                getString(R.string.mitm_redirect_desc),
                R.drawable.ic_hex_mitm_redirect,
                actionListener@ { action ->
                        if (!System.checkNetworking(this@MITM))
                            return@actionListener

                        val activity = action.runningState

                        if (!activity.value) {
                            setStoppedState()

                            RedirectionDialog(
                                getString(R.string.mitm_redirection), this@MITM,
                                object : RedirectionDialogListener {
                                    override fun onInputEntered(
                                        address: String,
                                        port: String
                                    ) {
                                        var address = address
                                        if (!address.isEmpty() &&
                                            !port.isEmpty()
                                        ) {
                                            try {
                                                val iport =
                                                    Integer.parseInt(port)

                                                if (iport <= 0 || iport > 65535)
                                                    throw Exception(
                                                        getString(
                                                            R.string.error_port_outofrange
                                                        )
                                                    )

                                                address = if (
                                                    address.startsWith("http")
                                                ) address
                                                else "http://" + address

                                                val url = URL(address)
                                                address = url.getHost()

                                                activity.value = true
                                                mRunningActionName = action.name
                                                refreshSessionHeader()
                                                Toast.makeText(
                                                    this@MITM,
                                                    getString(R.string.tap_again),
                                                    Toast.LENGTH_LONG
                                                ).show()

                                                val faddress = address
                                                val fport = iport

                                                mSpoofSession = SpoofSession()

                                                mSpoofSession!!.start(
                                                    object :
                                                        OnSessionReadyListener {
                                                        override fun onSessionReady() {
                                                            System.getProxy()!!
                                                                .setRedirection(
                                                                    faddress,
                                                                    fport
                                                                )
                                                        }

                                                        override fun onError(
                                                            error: String?,
                                                            resId: Int
                                                        ) {
                                                            var error = error
                                                            error = if (
                                                                error == null
                                                            ) getString(resId)
                                                            else error
                                                            setSpoofErrorState(
                                                                error
                                                            )
                                                        }
                                                    }
                                                )
                                            } catch (e: Exception) {
                                                ErrorDialog(
                                                    getString(R.string.error),
                                                    e.message, this@MITM
                                                ).show()
                                            }
                                        } else
                                            ErrorDialog(
                                                getString(R.string.error),
                                                getString(
                                                    R.string.error_invalid_address_or_port
                                                ), this@MITM
                                            ).show()
                                    }
                                }
                            ).show()
                        } else
                            setStoppedState()
                }, null
            )
        )

        mActions.add(
            Action(
                getString(R.string.mitm_image_replace),
                getString(R.string.mitm_image_replace_desc),
                R.drawable.ic_hex_mitm_image,
                actionListener@ { action ->
                        if (!System.checkNetworking(this@MITM))
                            return@actionListener

                        val activity = action.runningState

                        if (!activity.value) {
                            setStoppedState()

                            ChoiceDialog(
                                this@MITM, getString(R.string.choose_source),
                                arrayOf(
                                    getString(R.string.local_images), "Web URL"
                                ),
                                object : ChoiceDialogListener {
                                    override fun onChoice(choice: Int) {
                                        if (choice == 0) {
                                            try {
                                                mCurrentActivity = activity
                                                startActivityForResult(
                                                    mImagePicker!!, SELECT_PICTURE
                                                )
                                            } catch (
                                                e: ActivityNotFoundException
                                            ) {
                                                ErrorDialog(
                                                    getString(R.string.error),
                                                    getString(
                                                        R.string.error_image_intent
                                                    ), this@MITM
                                                ).show()
                                            }
                                        } else {
                                            InputDialog(
                                                getString(R.string.image),
                                                getString(
                                                    R.string.enter_image_url
                                                ),
                                                "",
                                                true,
                                                false,
                                                this@MITM,
                                                object : InputDialogListener {
                                                    override fun onInputEntered(
                                                        input: String
                                                    ) {
                                                        var image = input.trim()

                                                        if (!image.isEmpty()) {
                                                            image = if (
                                                                image.startsWith(
                                                                    "http"
                                                                )
                                                            ) image
                                                            else "http://" + image

                                                            activity.value = true
                                                mRunningActionName = action.name
                                                refreshSessionHeader()

                                                            val resource = image
                                                            mSpoofSession =
                                                                SpoofSession()
                                                            try {
                                                                mSpoofSession!!
                                                                    .start(
                                                                        object :
                                                                            OnSessionReadyListener {
                                                                            override fun onSessionReady() {
                                                                                System.getProxy()!!
                                                                                    .setFilter(
                                                                                        object :
                                                                                            ProxyFilter {
                                                                                            override fun onDataReceived(
                                                                                                headers: String?,
                                                                                                data: String?
                                                                                            ): String? {
                                                                                                var data =
                                                                                                    data
                                                                                                // handle img tags
                                                                                                data =
                                                                                                    data!!.replace(
                                                                                                        Regex(
                                                                                                            "(?i)<img([^/]+)src=(['\"])[^'\"]+(['\"])"
                                                                                                        ),
                                                                                                        "<img$1src=$2" + resource + "$3"
                                                                                                    )

                                                                                                // handle css background declarations
                                                                                                data =
                                                                                                    data.replace(
                                                                                                        Regex(
                                                                                                            "(?i)background\\s*(:|-)\\s*url\\s*[\\(|:][^\\);]+\\)?.*"
                                                                                                        ),
                                                                                                        "background: url(" + resource + ")"
                                                                                                    )

                                                                                                return data
                                                                                            }
                                                                                        }
                                                                                    )
                                                                            }

                                                                            override fun onError(
                                                                                error: String?,
                                                                                resId: Int
                                                                            ) {
                                                                                var error =
                                                                                    error
                                                                                error =
                                                                                    if (error == null)
                                                                                        getString(
                                                                                            resId
                                                                                        )
                                                                                    else
                                                                                        error
                                                                                setSpoofErrorState(
                                                                                    error
                                                                                )
                                                                            }
                                                                        }
                                                                    )

                                                                Toast.makeText(
                                                                    this@MITM,
                                                                    getString(
                                                                        R.string.tap_again
                                                                    ),
                                                                    Toast.LENGTH_LONG
                                                                ).show()
                                                            } catch (
                                                                e: ChildManager.ChildNotStartedException
                                                            ) {
                                                                Toast.makeText(
                                                                    this@MITM,
                                                                    getString(
                                                                        R.string.child_not_started
                                                                    ),
                                                                    Toast.LENGTH_LONG
                                                                ).show()
                                                            }
                                                        } else
                                                            ErrorDialog(
                                                                getString(
                                                                    R.string.error
                                                                ),
                                                                getString(
                                                                    R.string.error_image_url
                                                                ), this@MITM
                                                            ).show()
                                                    }
                                                }
                                            ).show()
                                        }
                                    }
                                }
                            ).show()
                        } else {
                            mCurrentActivity = null
                            setStoppedState()
                        }
                }, null
            )
        )

        mActions.add(
            Action(
                getString(R.string.mitm_video_replace),
                getString(R.string.mitm_video_replace_desc),
                R.drawable.ic_hex_mitm_video,
                actionListener@ { action ->
                        if (!System.checkNetworking(this@MITM))
                            return@actionListener

                        val activity = action.runningState

                        if (!activity.value) {
                            setStoppedState()

                            InputDialog(
                                getString(R.string.video),
                                getString(R.string.enter_video_url),
                                "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                                true,
                                false,
                                this@MITM,
                                object : InputDialogListener {
                                    override fun onInputEntered(input: String) {
                                        val video = input.trim()
                                        val matcher =
                                            YOUTUBE_PATTERN.matcher(input)

                                        if (!video.isEmpty() &&
                                            matcher != null && matcher.find()
                                        ) {
                                            val videoId: String? =
                                                matcher.group(1)

                                            mSpoofSession = SpoofSession()
                                            try {
                                                mSpoofSession!!.start(
                                                    object :
                                                        OnSessionReadyListener {
                                                        override fun onSessionReady() {
                                                            System.getProxy()!!
                                                                .setFilter(
                                                                    object :
                                                                        ProxyFilter {
                                                                        override fun onDataReceived(
                                                                            headers: String?,
                                                                            data: String?
                                                                        ): String? {
                                                                            var data =
                                                                                data
                                                                            if (data!!.matches(
                                                                                    Regex(
                                                                                        "(?s).+/v=[a-zA-Z0-9_-]+.+"
                                                                                    )
                                                                                )
                                                                            )
                                                                                data =
                                                                                    data.replace(
                                                                                        Regex(
                                                                                            "(?s)/v=[a-zA-Z0-9_-]+"
                                                                                        ),
                                                                                        "/v=" + videoId
                                                                                    )
                                                                            else if (data.matches(
                                                                                    Regex(
                                                                                        "(?s).+/v/[a-zA-Z0-9_-]+.+"
                                                                                    )
                                                                                )
                                                                            )
                                                                                data =
                                                                                    data.replace(
                                                                                        Regex(
                                                                                            "(?s)/v/[a-zA-Z0-9_-]+"
                                                                                        ),
                                                                                        "/v/" + videoId
                                                                                    )
                                                                            else if (data.matches(
                                                                                    Regex(
                                                                                        "(?s).+/embed/[a-zA-Z0-9_-]+.+"
                                                                                    )
                                                                                )
                                                                            )
                                                                                data =
                                                                                    data.replace(
                                                                                        Regex(
                                                                                            "(?s)/embed/[a-zA-Z0-9_-]+"
                                                                                        ),
                                                                                        "/embed/" + videoId
                                                                                    )

                                                                            return data
                                                                        }
                                                                    }
                                                                )
                                                        }

                                                        override fun onError(
                                                            error: String?,
                                                            resId: Int
                                                        ) {
                                                            var error = error
                                                            error = if (
                                                                error == null
                                                            ) getString(resId)
                                                            else error
                                                            setSpoofErrorState(
                                                                error
                                                            )
                                                        }
                                                    }
                                                )

                                                activity.value = true
                                                mRunningActionName = action.name
                                                refreshSessionHeader()

                                                Toast.makeText(
                                                    this@MITM,
                                                    getString(R.string.tap_again),
                                                    Toast.LENGTH_LONG
                                                ).show()
                                            } catch (
                                                e: ChildManager.ChildNotStartedException
                                            ) {
                                                System.errorLogging(e)
                                                Toast.makeText(
                                                    this@MITM,
                                                    getString(
                                                        R.string.child_not_started
                                                    ),
                                                    Toast.LENGTH_LONG
                                                ).show()
                                            }
                                        } else
                                            ErrorDialog(
                                                getString(R.string.error),
                                                getString(
                                                    R.string.error_video_url
                                                ), this@MITM
                                            ).show()
                                    }
                                }
                            ).show()
                        } else
                            setStoppedState()
                }, null
            )
        )

        mActions.add(
            Action(
                getString(R.string.mitm_script_injection),
                getString(R.string.mitm_script_injection_desc),
                R.drawable.ic_hex_mitm_injection,
                actionListener@ { action ->
                        if (!System.checkNetworking(this@MITM))
                            return@actionListener

                        val activity = action.runningState

                        if (!activity.value) {
                            setStoppedState()

                            ChoiceDialog(
                                this@MITM, getString(R.string.choose_method),
                                arrayOf(
                                    getString(R.string.local_files),
                                    getString(R.string.custom_code)
                                ),
                                object : ChoiceDialogListener {
                                    override fun onChoice(choice: Int) {
                                        if (choice == 0) {
                                            try {
                                                mCurrentActivity = activity
                                                startActivityForResult(
                                                    mScriptPicker!!, SELECT_SCRIPT
                                                )
                                            } catch (
                                                e: ActivityNotFoundException
                                            ) {
                                                ErrorDialog(
                                                    getString(R.string.error),
                                                    getString(
                                                        R.string.error_file_intent
                                                    ), this@MITM
                                                ).show()
                                            }
                                        } else {
                                            InputDialog(
                                                "Javascript",
                                                getString(
                                                    R.string.enter_js_code
                                                ),
                                                "<script type=\"text/javascript\">\n" +
                                                    "  alert('This site has been hacked with cSploit!');\n" +
                                                    "</script>",
                                                true,
                                                false,
                                                this@MITM,
                                                object : InputDialogListener {
                                                    override fun onInputEntered(
                                                        input: String
                                                    ) {
                                                        val js = input.trim()
                                                        if (!js.isEmpty() ||
                                                            !js.startsWith(
                                                                "<script"
                                                            )
                                                        ) {
                                                            mSpoofSession =
                                                                SpoofSession()
                                                            try {
                                                                mSpoofSession!!
                                                                    .start(
                                                                        object :
                                                                            OnSessionReadyListener {
                                                                            override fun onSessionReady() {
                                                                                System.getProxy()!!
                                                                                    .setFilter(
                                                                                        object :
                                                                                            ProxyFilter {
                                                                                            override fun onDataReceived(
                                                                                                headers: String?,
                                                                                                data: String?
                                                                                            ): String? {
                                                                                                return data!!.replace(
                                                                                                    Regex(
                                                                                                        "(?i)</head>"
                                                                                                    ),
                                                                                                    js + "</head>"
                                                                                                )
                                                                                            }
                                                                                        }
                                                                                    )
                                                                            }

                                                                            override fun onError(
                                                                                error: String?,
                                                                                resId: Int
                                                                            ) {
                                                                                var error =
                                                                                    error
                                                                                error =
                                                                                    if (error == null)
                                                                                        getString(
                                                                                            resId
                                                                                        )
                                                                                    else
                                                                                        error
                                                                                setSpoofErrorState(
                                                                                    error
                                                                                )
                                                                            }
                                                                        }
                                                                    )

                                                                activity.value = true
                                                mRunningActionName = action.name
                                                refreshSessionHeader()

                                                                Toast.makeText(
                                                                    this@MITM,
                                                                    getString(
                                                                        R.string.tap_again
                                                                    ),
                                                                    Toast.LENGTH_LONG
                                                                ).show()
                                                            } catch (
                                                                e: ChildManager.ChildNotStartedException
                                                            ) {
                                                                System.errorLogging(
                                                                    e
                                                                )
                                                                Toast.makeText(
                                                                    this@MITM,
                                                                    getString(
                                                                        R.string.child_not_started
                                                                    ),
                                                                    Toast.LENGTH_LONG
                                                                ).show()
                                                            }
                                                        } else
                                                            ErrorDialog(
                                                                getString(
                                                                    R.string.error
                                                                ),
                                                                getString(
                                                                    R.string.error_js_code
                                                                ), this@MITM
                                                            ).show()
                                                    }
                                                }
                                            ).show()
                                        }
                                    }
                                }
                            ).show()
                        } else {
                            mCurrentActivity = null
                            setStoppedState()
                        }
                }, null
            )
        )

        mActions.add(
            Action(
                getString(R.string.mitm_custom),
                getString(R.string.mitm_custom_desc),
                R.drawable.ic_hex_mitm_custom,
                actionListener@ { action ->
                        if (!System.checkNetworking(this@MITM))
                            return@actionListener

                        val activity = action.runningState

                        if (!activity.value) {
                            setStoppedState()

                            CustomFilterDialog(
                                getString(R.string.custom_filter), this@MITM,
                                object : CustomFilterDialogListener {
                                    override fun onInputEntered(
                                        from: ArrayList<String>,
                                        to: ArrayList<String>
                                    ) {
                                        if (!from.isEmpty() && !to.isEmpty()) {
                                            try {
                                                for (exp in from) {
                                                    Pattern.compile(exp)
                                                }

                                                mSpoofSession = SpoofSession()
                                                mSpoofSession!!.start(
                                                    object :
                                                        OnSessionReadyListener {
                                                        override fun onSessionReady() {
                                                            System.getProxy()!!
                                                                .setFilter(
                                                                    object :
                                                                        ProxyFilter {
                                                                        override fun onDataReceived(
                                                                            headers: String?,
                                                                            data: String?
                                                                        ): String? {
                                                                            var data =
                                                                                data
                                                                            for (i in 0 until from.size) {
                                                                                data =
                                                                                    data!!.replace(
                                                                                        Regex(
                                                                                            from.get(
                                                                                                i
                                                                                            )
                                                                                        ),
                                                                                        to.get(i)
                                                                                    )
                                                                            }

                                                                            return data
                                                                        }
                                                                    }
                                                                )
                                                        }

                                                        override fun onError(
                                                            error: String?,
                                                            resId: Int
                                                        ) {
                                                            var error = error
                                                            error = if (
                                                                error == null
                                                            ) getString(resId)
                                                            else error
                                                            setSpoofErrorState(
                                                                error
                                                            )
                                                        }
                                                    }
                                                )

                                                activity.value = true
                                                mRunningActionName = action.name
                                                refreshSessionHeader()

                                                Toast.makeText(
                                                    this@MITM,
                                                    getString(R.string.tap_again),
                                                    Toast.LENGTH_LONG
                                                ).show()
                                            } catch (e: PatternSyntaxException) {
                                                ErrorDialog(
                                                    getString(R.string.error),
                                                    getString(
                                                        R.string.error_filter
                                                    ) + ": " +
                                                        e.getDescription() +
                                                        " .", this@MITM
                                                ).show()
                                            } catch (
                                                e: ChildManager.ChildNotStartedException
                                            ) {
                                                System.errorLogging(e)
                                                Toast.makeText(
                                                    this@MITM,
                                                    getString(
                                                        R.string.child_not_started
                                                    ),
                                                    Toast.LENGTH_LONG
                                                ).show()
                                            }
                                        } else
                                            ErrorDialog(
                                                getString(R.string.error),
                                                getString(R.string.error_filter),
                                                this@MITM
                                            ).show()
                                    }
                                }
                            ).show()
                        } else
                            setStoppedState()
                }, null
            )
        )
        refreshSessionHeader()
        val target: Target? = System.getCurrentTarget()
        log(
            "Listo. Objetivo: " +
                (if (target == null) "sin objetivo" else target.toString()) +
                " · " + mActions.size + " acciones."
        )
    }


    // ------------------------------------------------------------------
    // Compose puro (rediseño sobrio): cabecera, héroe, puertos,
    // acciones, registro en vivo y barra inferior.
    // ------------------------------------------------------------------

    @Composable
    override fun ComposeContent() {
        val phosphor = org.csploit.android.ui.compose.CSploitTokens.Phosphor
        val pale = org.csploit.android.ui.compose.CSploitTokens.Muted
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = org.csploit.android.ui.compose.CSploitTokens.Background
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .padding(
                            start = 20.dp, top = 12.dp,
                            end = 20.dp, bottom = 20.dp
                        )
                ) {
                    // Cabecera: volver, título y ajustes de sesión.
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "←",
                            color = Color.White,
                            fontSize = 24.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .size(44.dp)
                                .clickable { onBackPressed() }
                                .padding(top = 6.dp)
                        )
                        Column(
                            modifier = Modifier.weight(1f),
                            horizontalAlignment =
                                Alignment.CenterHorizontally
                        ) {
                            Text(
                                "Sesión de red",
                                color = Color.White,
                                fontSize = 20.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                headerSubtitle,
                                color = pale,
                                fontSize = 13.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Text(
                            "⋮",
                            color = Color.White,
                            fontSize = 24.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .size(44.dp)
                                .clickable {
                                    // Ajustes reales de puertos/proxy.
                                    @Suppress("DEPRECATION")
                                    startActivityForResult(
                                        Intent(
                                            this@MITM,
                                            SettingsActivity::class.java
                                        ),
                                        SettingsFragment.SETTINGS_DONE
                                    )
                                }
                                .padding(top = 6.dp)
                        )
                    }

                    // Héroe: objetivo, detalle, estado y parada.
                    @Suppress("UNUSED_EXPRESSION")
                    headerTick
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 10.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .background(Color(0xFF07110A))
                            .border(
                                1.dp, Color(0xFF1E4D2A),
                                RoundedCornerShape(16.dp)
                            )
                            .padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(58.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .background(Color(0xFF0B3316))
                                .padding(11.dp)
                        ) {
                            Image(
                                painter = painterResource(
                                    R.drawable.ic_hex_mitm
                                ),
                                contentDescription = null,
                                contentScale = ContentScale.Fit,
                                modifier = Modifier.fillMaxSize()
                            )
                        }
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .padding(start = 14.dp)
                        ) {
                            Text(
                                targetName,
                                color = Color.White,
                                fontSize = 19.sp,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                targetDetail,
                                color = phosphor,
                                fontSize = 14.sp,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                if (sessionRunning)
                                    "● En vivo" else "○ Sin sesión",
                                color = if (sessionRunning)
                                    phosphor else pale,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier
                                    .padding(top = 7.dp)
                                    .clip(RoundedCornerShape(50))
                                    .background(Color(0xFF0B3316))
                                    .padding(
                                        horizontal = 11.dp,
                                        vertical = 4.dp
                                    )
                            )
                        }
                        Text(
                            "■",
                            color = if (sessionRunning)
                                phosphor else pale,
                            fontSize = 20.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .padding(start = 10.dp)
                                .size(52.dp)
                                .alpha(if (sessionRunning) 1f else 0.35f)
                                .clip(RoundedCornerShape(14.dp))
                                .background(Color(0xFF0B3316))
                                .clickable {
                                    if (isSessionRunning())
                                        setStoppedState()
                                    else
                                        Toast.makeText(
                                            this@MITM,
                                            "Sin sesión activa",
                                            Toast.LENGTH_SHORT
                                        ).show()
                                }
                                .padding(top = 12.dp)
                        )
                    }

                    // Puertos reales.
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 12.dp)
                    ) {
                        StatCell("Acciones", mActions.size.toString(), pale)
                        StatCell(
                            "Proxy HTTP",
                            System.HTTP_PROXY_PORT.toString(), pale
                        )
                        StatCell(
                            "Servidor",
                            System.HTTP_SERVER_PORT.toString(), pale
                        )
                        StatCell(
                            "HTTPS",
                            System.HTTPS_REDIR_PORT.toString(), pale
                        )
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "Acciones de la sesión",
                            color = Color.White,
                            fontSize = 17.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.weight(1f)
                        )
                        Text(
                            "Toca de nuevo para detener",
                            color = phosphor,
                            fontSize = 12.sp
                        )
                    }

                    LazyColumn(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                            .padding(top = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        items(mActions) { action ->
                            ActionRow(action, phosphor, pale)
                        }
                    }

                    // Registro en vivo.
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(Color(0xFF04140A))
                            .border(
                                1.dp, Color(0xFF1E4D2A),
                                RoundedCornerShape(12.dp)
                            )
                            .padding(
                                horizontal = 12.dp, vertical = 8.dp
                            )
                    ) {
                        Text(
                            "REGISTRO EN VIVO",
                            color = phosphor,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                        val logScroll = rememberScrollState()
                        LaunchedEffect(logLines.size) {
                            logScroll.animateScrollTo(
                                logScroll.maxValue
                            )
                        }
                        Text(
                            logLines.joinToString("\n"),
                            color = phosphor,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = 72.dp)
                                .verticalScroll(logScroll)
                                .padding(top = 4.dp)
                        )
                    }
                }
                MitmBottomNav(phosphor, pale)
            }
        }
    }

    @Composable
    private fun androidx.compose.foundation.layout.RowScope.StatCell(
        label: String,
        value: String,
        pale: Color
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(label, color = pale, fontSize = 13.sp)
            Text(
                value,
                color = Color.White,
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }

    @Composable
    private fun ActionRow(action: Action, phosphor: Color, pale: Color) {
        val enabled = action.enabler == null ||
            action.enabler!!.isEnabled()
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .alpha(if (enabled) 1f else 0.45f)
                .clip(RoundedCornerShape(16.dp))
                .background(Color(0xFF07110A))
                .border(
                    1.dp, Color(0xFF1E4D2A), RoundedCornerShape(16.dp)
                )
                .clickable(enabled = enabled) {
                    log("Acción: " + action.name + ".")
                    action.listener?.invoke(action)
                    refreshSessionHeader()
                    // Algunas acciones confirman en diálogo o fallan
                    // de forma asíncrona; el estado se relee después.
                    Handler(Looper.getMainLooper()).postDelayed(
                        { refreshSessionHeader() }, 1200
                    )
                }
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(52.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(Color(0xFF0B3316))
                    .padding(8.dp)
            ) {
                Image(
                    painter = painterResource(action.resourceId),
                    contentDescription = stringResource(R.string.app_name),
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.fillMaxSize()
                )
            }
            Column(
                modifier = Modifier
                    .weight(1f)
                    .padding(start = 14.dp)
            ) {
                Text(
                    action.name ?: "",
                    color = Color.White,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    action.description ?: "",
                    color = pale,
                    fontSize = 14.sp,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(top = 3.dp)
                )
            }
            if (action.name == mRunningActionName &&
                action.runningState.value
            )
                CircularProgressIndicator(
                    color = phosphor,
                    modifier = Modifier.size(24.dp)
                )
        }
    }

    /** Barra inferior del diseño, cableada a pantallas reales. */
    @Composable
    private fun MitmBottomNav(phosphor: Color, pale: Color) {
        var scanning by mutableStateOf(BottomNav.isScanningReal())
        LaunchedEffect(Unit) {
            while (true) {
                scanning = BottomNav.isScanningReal()
                delay(500)
            }
        }
        Box(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 22.dp)
                    .clip(
                        RoundedCornerShape(
                            topStart = 20.dp, topEnd = 20.dp
                        )
                    )
                    .background(Color(0xFF07110A))
                    .padding(
                        start = 8.dp, top = 8.dp,
                        end = 8.dp, bottom = 10.dp
                    ),
                verticalAlignment = Alignment.CenterVertically
            ) {
                BottomNavItem(
                    R.drawable.ic_ui_home, R.string.ui_devices,
                    false, phosphor, pale
                ) { navigateBottom(BottomNav.DEVICES) }
                BottomNavItem(
                    R.drawable.ic_ui_globe, R.string.ui_network,
                    false, phosphor, pale
                ) { navigateBottom(BottomNav.NETWORK) }
                Spacer(modifier = Modifier.weight(1f))
                BottomNavItem(
                    R.drawable.ic_ui_tools, R.string.ui_tools,
                    true, phosphor, pale
                ) { }
                BottomNavItem(
                    R.drawable.ic_ui_settings,
                    R.string.ui_settings_short,
                    false, phosphor, pale
                ) { navigateBottom(BottomNav.SETTINGS) }
            }
            // Botón central: escaneo real, gira solo escaneando.
            val transition = rememberInfiniteTransition(
                label = "radar"
            )
            val rotation by transition.animateFloat(
                initialValue = 0f,
                targetValue = 360f,
                animationSpec = infiniteRepeatable(
                    animation = tween(1600, easing = LinearEasing),
                    repeatMode = RepeatMode.Restart
                ),
                label = "radarRotation"
            )
            val pulse by transition.animateFloat(
                initialValue = 1f,
                targetValue = 1.07f,
                animationSpec = infiniteRepeatable(
                    animation = tween(650),
                    repeatMode = RepeatMode.Reverse
                ),
                label = "radarPulse"
            )
            Box(
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .size(64.dp)
                    .scale(if (scanning) pulse else 1f)
                    .clip(CircleShape)
                    .background(phosphor)
                    .clickable {
                        AppLog.button("Barra inferior: escaneo central")
                        val intent = Intent(
                            this@MITM, MainActivity::class.java
                        )
                        intent.addFlags(
                            Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                Intent.FLAG_ACTIVITY_SINGLE_TOP
                        )
                        intent.putExtra(
                            MainActivity.EXTRA_START_NETWORK_SCAN, true
                        )
                        startActivity(intent)
                    }
                    .padding(13.dp)
            ) {
                Image(
                    painter = painterResource(R.drawable.ic_radar_sweep),
                    contentDescription = stringResource(R.string.ui_scan),
                    modifier = Modifier
                        .fillMaxSize()
                        .rotate(if (scanning) rotation else 0f)
                )
            }
        }
    }

    @Composable
    private fun androidx.compose.foundation.layout.RowScope.BottomNavItem(
        iconRes: Int,
        labelRes: Int,
        selected: Boolean,
        phosphor: Color,
        pale: Color,
        onClick: () -> Unit
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .clip(RoundedCornerShape(50))
                .background(
                    if (selected) Color(0xFF0B3316) else Color.Transparent
                )
                .clickable { onClick() }
                .padding(vertical = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Image(
                painter = painterResource(iconRes),
                contentDescription = stringResource(labelRes),
                modifier = Modifier.size(24.dp)
            )
            Text(
                stringResource(labelRes),
                color = if (selected) phosphor else pale,
                fontSize = 11.sp,
                modifier = Modifier.padding(top = 2.dp)
            )
        }
    }

    private fun navigateBottom(index: Int) {
        val names = arrayOf(
            "Dispositivos", "Red", "Herramientas", "Ajustes"
        )
        AppLog.navigation("Barra inferior → " + names[index])
        when (index) {
            BottomNav.DEVICES -> {
                val intent = Intent(this, MainActivity::class.java)
                intent.addFlags(
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP
                )
                startActivity(intent)
            }
            BottomNav.NETWORK ->
                startActivity(
                    Intent(this, WifiScannerActivity::class.java)
                )
            BottomNav.TOOLS ->
                if (System.getCurrentTarget() != null) {
                    startActivity(
                        Intent(this, ActionActivity::class.java)
                    )
                } else {
                    Toast.makeText(
                        this, R.string.select_target, Toast.LENGTH_SHORT
                    ).show()
                    val intent = Intent(this, MainActivity::class.java)
                    intent.addFlags(
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                            Intent.FLAG_ACTIVITY_SINGLE_TOP
                    )
                    startActivity(intent)
                }
            BottomNav.SETTINGS ->
                startActivity(
                    Intent(this, SettingsUiActivity::class.java)
                )
        }
    }

    protected override fun onResume() {
        super.onResume()
        refreshSessionHeader()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        setStoppedState()
        super.onBackPressed()
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    companion object {
        private const val SELECT_PICTURE: Int = 1010
        private const val SELECT_SCRIPT: Int = 1011
        private val YOUTUBE_PATTERN: Pattern = Pattern.compile(
            "youtube\\.com/.*\\?v=([a-z0-9_-]+)", Pattern.CASE_INSENSITIVE
        )
    }
}
