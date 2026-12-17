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
package org.csploit.android.plugins

import android.graphics.Color
import android.os.Bundle
import android.view.View
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color as ComposeColor
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R
import org.csploit.android.core.Plugin
import org.csploit.android.core.System
import org.csploit.android.gui.dialogs.ErrorDialog
import org.csploit.android.net.Target
import org.csploit.android.net.Target.Type
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets

/**
 * Constructor de paquetes (diseno 04): chips TCP/UDP, destino y
 * puerto reales, payload con contador de bytes y vista previa
 * HEX de los bytes que se van a enviar, respuesta, Wake on LAN
 * para objetivos equipo y registro en vivo. Solo TCP/UDP, que
 * es lo que este plugin envia de verdad; sin ICMP/ARP ni
 * porcentajes inventados.
 */
open class PacketForger : Plugin(
    R.string.packet_forger, R.string.packet_forger_desc,
    arrayOf(Target.Type.ENDPOINT, Target.Type.REMOTE),
    Plugin.NO_LAYOUT, R.drawable.ic_hex_packet_forger
) {

    override fun hasComposeContent(): Boolean = true

    // Su cabecera Compose ya trae volver: no duplicarlo.
    override fun hasOwnComposeBack(): Boolean = true

    private val mProtocol =
        ComposeSpinnerState<String>(PROTOCOLS.toList())
    private val mPort = ComposeEditState()
    private val mWaitResponse =
        ComposeCheckState(initialText = "Esperar respuesta")
    private val mData = ComposeEditState()
    private var mBinaryData: ByteArray? = null
    private val mResponse = ComposeEditState()
    private val mSendButton =
        ComposeToggleState("■  Detener envío", "➤  Enviar")
    private val mSendWOL = ComposeTextState("Wake on LAN")
    private val mChipTcp = ComposeTextState("TCP")
    private val mChipUdp = ComposeTextState("UDP")
    private val mStateChip = ComposeTextState("● Listo")
    private val mByteCount = ComposeTextState("0")
    private val mPayloadCounter = ComposeTextState("0 bytes")
    private val mHexPreview = ComposeTextState("—")
    private val mTargetDetail = ComposeTextState()
    private val mHeaderSubtitle = ComposeTextState()
    private val mDestination = ComposeTextState()
    private var mLog: ComposeLiveLog? = null

    @Volatile
    private var mRunning: Boolean = false

    @Volatile
    private var mUserStopped: Boolean = false

    private var mSettingWolText: Boolean = false
    private var mThread: Thread? = null
    private var mSocket: Socket? = null
    private var mUdpSocket: DatagramSocket? = null

    public override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        if (isDark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        super.onCreate(savedInstanceState)

        mLog = ComposeLiveLog(this)

        val target: Target? = System.getCurrentTarget()
        val destination = if (target == null) "Sin objetivo"
            else target.getCommandLineRepresentation()
        mHeaderSubtitle.setText(destination + " · Paquetes")
        mDestination.setText(destination)

        if (target == null || target.getType() != Type.ENDPOINT)
            mSendWOL.visibility = View.GONE

        mProtocol.setSelection(TCP_PROTOCOL)

        mData.afterTextChanged = {
            // Editar el texto invalida el binario Wake on
            // LAN: se enviara el texto, no el paquete magico.
            if (!mSettingWolText)
                mBinaryData = null
            refreshPreview()
        }
        mPort.afterTextChanged = { refreshPreview() }

        selectProtocol(TCP_PROTOCOL)
        refreshPreview()
        if (mLog != null)
            mLog!!.log(
                "Listo. Destino: " + destination
                    + " · TCP/UDP."
            )
    }

    private fun clearRequest() {
        if (mRunning)
            return
        mBinaryData = null
        mData.setText("")
        mResponse.setText("")
        setState("● Listo", true)
        refreshPreview()
        if (mLog != null)
            mLog!!.log("Petición y respuesta limpiadas.")
    }

    private fun selectProtocol(protocol: Int) {
        mProtocol.setSelection(protocol)
        val tcp = protocol == TCP_PROTOCOL
        mChipTcp.setBackgroundResource(
            if (tcp)
                R.drawable.bg_chip_selected_ui
            else
                R.drawable.bg_design04_chip
        )
        mChipTcp.setTextColor(if (tcp) Color.rgb(0x03, 0x15, 0x07) else Color.WHITE)
        mChipUdp.setBackgroundResource(
            if (tcp)
                R.drawable.bg_design04_chip
            else
                R.drawable.bg_chip_selected_ui
        )
        mChipUdp.setTextColor(if (tcp) Color.WHITE else Color.rgb(0x03, 0x15, 0x07))
        refreshPreview()
    }

    private fun setState(text: String?, ok: Boolean) {
        mStateChip.setText(text)
        mStateChip.setTextColor(
            if (ok) Color.rgb(0x39, 0xFF, 0x6A)
            else Color.rgb(0xFF, 0xB0, 0x20)
        )
    }

    /** Bytes reales que saldrian ahora: binario WOL o texto UTF-8. */
    private fun currentPayloadBytes(): ByteArray {
        if (mBinaryData != null)
            return mBinaryData!!
        val data = mData.text
        return data.toByteArray(StandardCharsets.UTF_8)
    }

    /** Contador, destino:puerto y HEX de los bytes reales. */
    private fun refreshPreview() {
        val bytes = currentPayloadBytes()
        mByteCount.setText(bytes.size.toString())
        mPayloadCounter.setText(
            bytes.size.toString() + " bytes"
                + (if (mBinaryData != null) " · binario Wake on LAN" else "")
        )
        val target: Target? = System.getCurrentTarget()
        val destination = if (target == null) "Sin objetivo"
            else target.getCommandLineRepresentation()
        val port = mPort.text.toString().trim()
        mTargetDetail.setText(
            PROTOCOLS[mProtocol.selectedItemPosition]
                + " → " + destination + (if (port.isEmpty()) "" else ":" + port)
        )
        if (bytes.size == 0) {
            mHexPreview.setText("—")
            return
        }
        val hex = StringBuilder()
        val shown = Math.min(bytes.size, HEX_PREVIEW_MAX_BYTES)
        for (i in 0 until shown) {
            if (i > 0)
                hex.append(if (i % 12 == 0) '\n' else ' ')
            hex.append(String.format("%02X", bytes[i].toInt() and 0xFF))
        }
        if (bytes.size > shown)
            hex.append(" … (+").append(bytes.size - shown).append(" bytes)")
        mHexPreview.setText(hex.toString())
    }

    private fun onSendClick() {
        if (mRunning) {
            mUserStopped = true
            if (mLog != null)
                mLog!!.log("Detención pedida por el usuario…")
            setStoppedState(null)
            setState("○ Detenido", false)
            return
        }
        startSend()
    }

    private fun startSend() {
        val protocol = mProtocol.selectedItemPosition
        val data = mData.text.toString()
        val waitResponse = mWaitResponse.isChecked
        val target: Target? = System.getCurrentTarget()
        var port: Int
        try {
            port = Integer.parseInt(mPort.text.toString().trim())
        } catch (e: Exception) {
            port = -1
        }
        if (target == null) {
            mSendButton.isChecked = false
            ErrorDialog(getString(R.string.error), "Sin objetivo", this)
                .show()
            return
        }
        if (port <= 0 || port > 65535) {
            mSendButton.isChecked = false
            setState("● Puerto no válido", false)
            if (mLog != null)
                mLog!!.log("Puerto no válido: escribe 1-65535.")
            ErrorDialog(
                getString(R.string.error),
                getString(R.string.invalid_port), this
            ).show()
            return
        }
        if (data.isEmpty() && mBinaryData == null) {
            mSendButton.isChecked = false
            setState("● Payload vacío", false)
            if (mLog != null)
                mLog!!.log("Payload vacío: nada que enviar.")
            ErrorDialog(
                getString(R.string.error),
                getString(R.string.request_empty), this
            ).show()
            return
        }

        val sendPort = port
        val payload = currentPayloadBytes()
        mResponse.setText("")
        mRunning = true
        mUserStopped = false
        setState("● Enviando…", true)
        if (mLog != null)
            mLog!!.log(
                "Enviando " + PROTOCOLS[protocol] + " a "
                    + target.getCommandLineRepresentation() + ":" + sendPort
                    + " · " + payload.size + " bytes"
                    + (if (waitResponse) " · esperando respuesta" else "") + "."
            )

        mThread = Thread(object : Runnable {
            override fun run() {
                var error: String? = null
                var responseText: String? = null
                try {
                    if (protocol == TCP_PROTOCOL) {
                        mSocket = Socket()
                        mSocket!!.connect(
                            InetSocketAddress(
                                target.getCommandLineRepresentation(),
                                sendPort
                            ), SOCKET_TIMEOUT_MS
                        )
                        mSocket!!.setSoTimeout(SOCKET_TIMEOUT_MS)
                        val writer = mSocket!!.getOutputStream()
                        writer.write(payload)
                        writer.flush()

                        if (waitResponse) {
                            val reader = BufferedReader(
                                InputStreamReader(
                                    mSocket!!.getInputStream(),
                                    StandardCharsets.UTF_8
                                )
                            )
                            var line: String?
                            val responseBuilder = StringBuilder()
                            while (true) {
                                line = reader.readLine()
                                if (line == null)
                                    break
                                responseBuilder.append(line).append("\n")
                            }
                            responseText = responseBuilder.toString()
                            reader.close()
                        }
                        writer.close()
                        mSocket!!.close()
                    } else {
                        mUdpSocket = DatagramSocket()
                        mUdpSocket!!.setSoTimeout(SOCKET_TIMEOUT_MS)
                        val packet = DatagramPacket(
                            payload,
                            payload.size, target.getAddress(), sendPort
                        )
                        mUdpSocket!!.send(packet)

                        if (waitResponse) {
                            val buffer = ByteArray(4096)
                            val response = DatagramPacket(
                                buffer, buffer.size
                            )
                            mUdpSocket!!.receive(response)
                            responseText = String(
                                response.getData(),
                                response.getOffset(), response.getLength(),
                                StandardCharsets.UTF_8
                            )
                        }
                        mUdpSocket!!.close()
                    }
                } catch (e: Exception) {
                    error = if (e.message == null)
                        e.javaClass.simpleName else e.message
                }

                mBinaryData = null
                val errorMessage = error
                val received = responseText
                this@PacketForger.runOnUiThread(object : Runnable {
                    override fun run() {
                        if (mUserStopped) {
                            setStoppedState(null)
                            setState("○ Detenido", false)
                            refreshPreview()
                            return
                        }
                        if (received != null) {
                            mResponse.setText(received)
                            if (mLog != null)
                                mLog!!.log(
                                    "Respuesta recibida: "
                                        + received.toByteArray(
                                            StandardCharsets.UTF_8
                                        ).size
                                        + " bytes."
                                )
                        }
                        if (errorMessage == null) {
                            Toast.makeText(
                                this@PacketForger,
                                getString(R.string.request_sent),
                                Toast.LENGTH_SHORT
                            ).show()
                            setState(
                                if (received != null)
                                    "● Respuesta recibida" else "● Enviado",
                                true
                            )
                            if (mLog != null)
                                mLog!!.log(
                                    "Paquete enviado a "
                                        + target.getCommandLineRepresentation()
                                        + ":" + sendPort + "."
                                )
                        } else {
                            setState("● Error de envío", false)
                            if (mLog != null)
                                mLog!!.log("Error de envío: " + errorMessage)
                        }
                        setStoppedState(errorMessage)
                        refreshPreview()
                    }
                })
            }
        }, "packet-forger-send")
        mThread!!.start()
    }

    private fun prepareWakeOnLan() {
        if (mRunning)
            return
        val target: Target? = System.getCurrentTarget()
        val endpoint = if (target == null) null else target.getEndpoint()
        val mac = if (endpoint == null) null else endpoint.getHardware()

        if (mac == null) {
            Toast.makeText(
                this, getString(R.string.couldnt_send_wol_packet),
                Toast.LENGTH_SHORT
            ).show()
            if (mLog != null)
                mLog!!.log("Wake on LAN: el objetivo no tiene MAC conocida.")
            return
        }
        mResponse.setText("")
        selectProtocol(UDP_PROTOCOL)
        mPort.setText("9")

        mBinaryData = ByteArray(6 + 16 * mac.size)
        for (i in 0 until 6)
            mBinaryData!![i] = 0xFF.toByte()
        var i = 6
        while (i < mBinaryData!!.size) {
            java.lang.System.arraycopy(mac, 0, mBinaryData, i, mac.size)
            i += mac.size
        }

        val hexBuilder = StringBuilder()
        for (j in 0 until mBinaryData!!.size)
            hexBuilder.append("\\x").append(
                String.format("%02X", mBinaryData!![j].toInt() and 0xFF)
            )
        // El texto es solo representacion: el envio usa el
        // binario real guardado en mBinaryData.
        mSettingWolText = true
        mData.setText(hexBuilder.toString())
        mSettingWolText = false
        setState("● Wake on LAN listo", true)
        refreshPreview()
        if (mLog != null)
            mLog!!.log(
                "Wake on LAN preparado para "
                    + endpoint!!.getHardwareAsString() + ": "
                    + mBinaryData!!.size + " bytes por UDP/9. "
                    + "Pulsa Enviar."
            )
        Toast.makeText(
            this, getString(R.string.customize_wol_port),
            Toast.LENGTH_SHORT
        ).show()
    }

    private fun setStoppedState(errorMessage: String?) {
        mSendButton.isChecked = false
        mRunning = false
        // Cerrar los sockets desbloquea el hilo de envio sin
        // recurrir al peligroso Thread.stop().
        try {
            if (mSocket != null)
                mSocket!!.close()
        } catch (e: Exception) {
        }
        try {
            if (mUdpSocket != null)
                mUdpSocket!!.close()
        } catch (e: Exception) {
        }
        mSocket = null
        mUdpSocket = null
        mThread = null

        if (errorMessage != null && !isFinishing())
            ErrorDialog(getString(R.string.error), errorMessage, this)
                .show()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        mUserStopped = true
        setStoppedState(null)
        super.onBackPressed()
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }


    /** Pantalla Compose pura (diseno 04, sin layout XML). */
    @Composable
    override fun ComposeContent() {
        PluginScreen(this) {
            PluginHeader(
                title = "Constructor",
                subtitle = mHeaderSubtitle.displayText(),
                onBack = { onBackPressed() },
                rightText = "⋮",
                rightDescription =
                    "Limpiar petición y respuesta",
                onRight = { clearRequest() }
            )
            Spacer(Modifier.height(10.dp))
            PluginCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    PluginIconBox(R.drawable.ic_hex_packet_forger)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            "Paquete personalizado",
                            color = ComposeColor.White,
                            fontSize = 19.sp,
                            fontWeight = FontWeight.Bold
                        )
                        StateText(
                            mTargetDetail,
                            color = PluginColors.Phosphor,
                            fontSize = 14.sp, maxLines = 1
                        )
                        Spacer(Modifier.height(7.dp))
                        StateChip(mStateChip)
                    }
                    Spacer(Modifier.width(10.dp))
                    Column(
                        horizontalAlignment =
                            Alignment.CenterHorizontally
                    ) {
                        StateText(
                            mByteCount,
                            color = PluginColors.Phosphor,
                            fontSize = 24.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace
                        )
                        Text(
                            "bytes",
                            color = PluginColors.Muted,
                            fontSize = 12.sp
                        )
                    }
                }
            }
            Spacer(Modifier.height(14.dp))
            SectionTitle("Protocolo")
            Spacer(Modifier.height(7.dp))
            Row(Modifier.fillMaxWidth()) {
                SelectChip(
                    text = mChipTcp.displayText(),
                    selected = mProtocol.selectedItemPosition ==
                        TCP_PROTOCOL,
                    onClick = { selectProtocol(TCP_PROTOCOL) },
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                SelectChip(
                    text = mChipUdp.displayText(),
                    selected = mProtocol.selectedItemPosition ==
                        UDP_PROTOCOL,
                    onClick = { selectProtocol(UDP_PROTOCOL) },
                    modifier = Modifier.weight(1f)
                )
            }
            Spacer(Modifier.height(12.dp))
            Row(Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1.2f)) {
                    FieldLabel("Destino")
                    Spacer(Modifier.height(5.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(PluginColors.ChipBg)
                            .border(
                                1.dp, PluginColors.Border,
                                RoundedCornerShape(10.dp)
                            )
                            .padding(horizontal = 12.dp),
                        contentAlignment = Alignment.CenterStart
                    ) {
                        StateText(
                            mDestination,
                            fontSize = 14.sp, maxLines = 1,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    FieldLabel("Puerto destino")
                    Spacer(Modifier.height(5.dp))
                    PluginTextField(
                        state = mPort,
                        hint = "80",
                        keyboardType = KeyboardType.Number,
                        monospace = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
            Spacer(Modifier.height(4.dp))
            PluginCheckBox(mWaitResponse)
            Spacer(Modifier.height(4.dp))
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                SectionTitle(
                    "Payload", modifier = Modifier.weight(1f)
                )
                StateText(
                    mPayloadCounter,
                    color = PluginColors.Muted,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
            Spacer(Modifier.height(6.dp))
            PluginTextField(
                state = mData,
                hint = "GET / HTTP/1.1",
                singleLine = false,
                monospace = true,
                textColor = PluginColors.Phosphor,
                fontSize = 14.sp,
                height = 104.dp,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(12.dp))
            PluginCard(contentPadding = 12.dp) {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "◉  Vista previa",
                        color = ComposeColor.White,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        "HEX",
                        color = PluginColors.Phosphor,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.4.sp
                    )
                }
                Spacer(Modifier.height(8.dp))
                StateText(
                    mHexPreview,
                    color = PluginColors.Phosphor,
                    fontSize = 13.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
            Spacer(Modifier.height(12.dp))
            SectionTitle("Respuesta")
            Spacer(Modifier.height(6.dp))
            PluginTextField(
                state = mResponse,
                hint = "Sin respuesta todavía",
                singleLine = false,
                monospace = true,
                textColor = ComposeColor(0xFFD7E8DA),
                fontSize = 13.sp,
                height = 104.dp,
                readOnly = true,
                selectable = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(14.dp))
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (mSendWOL.visibility != View.GONE) {
                    OutlineButton(
                        text = mSendWOL.displayText(),
                        onClick = { prepareWakeOnLan() },
                        modifier = Modifier.weight(1f)
                    )
                }
                PrimaryButton(
                    text = if (mSendButton.isChecked)
                        mSendButton.textOn else mSendButton.textOff,
                    onClick = {
                        mSendButton.isChecked =
                            !mSendButton.isChecked
                        onSendClick()
                    },
                    modifier = Modifier.weight(1.2f)
                )
            }
            Spacer(Modifier.height(12.dp))
            LiveLogPanel(mLog)
        }
    }

    companion object {
        private const val TCP_PROTOCOL: Int = 0
        private const val UDP_PROTOCOL: Int = 1
        private val PROTOCOLS: Array<String> = arrayOf("TCP", "UDP")
        private const val SOCKET_TIMEOUT_MS: Int = 10000
        private const val HEX_PREVIEW_MAX_BYTES: Int = 256
    }
}
