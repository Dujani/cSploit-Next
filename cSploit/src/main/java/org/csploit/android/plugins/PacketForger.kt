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
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.view.View.OnClickListener
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import android.widget.ToggleButton
import org.csploit.android.R
import org.csploit.android.core.Plugin
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.gui.LiveLog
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
    R.layout.plugin_packet_forger, R.drawable.ic_hex_packet_forger
), OnClickListener {

    private var mProtocol: Spinner? = null
    private var mPort: EditText? = null
    private var mWaitResponse: CheckBox? = null
    private var mData: EditText? = null
    private var mBinaryData: ByteArray? = null
    private var mResponse: EditText? = null
    private var mSendButton: ToggleButton? = null
    private var mSendWOL: Button? = null
    private var mChipTcp: TextView? = null
    private var mChipUdp: TextView? = null
    private var mStateChip: TextView? = null
    private var mByteCount: TextView? = null
    private var mPayloadCounter: TextView? = null
    private var mHexPreview: TextView? = null
    private var mTargetDetail: TextView? = null
    private var mLog: LiveLog? = null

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

        mProtocol = findViewById<Spinner>(R.id.protocolSpinner)
        mPort = findViewById<EditText>(R.id.portText)
        mWaitResponse = findViewById<CheckBox>(R.id.responseCheckBox)
        mData = findViewById<EditText>(R.id.dataText)
        mResponse = findViewById<EditText>(R.id.responseText)
        mSendButton = findViewById<ToggleButton>(R.id.sendButton)
        mSendWOL = findViewById<Button>(R.id.sendWOL)
        mChipTcp = findViewById<TextView>(R.id.forgerChipTcp)
        mChipUdp = findViewById<TextView>(R.id.forgerChipUdp)
        mStateChip = findViewById<TextView>(R.id.forgerStateChip)
        mByteCount = findViewById<TextView>(R.id.forgerByteCount)
        mPayloadCounter = findViewById<TextView>(R.id.forgerPayloadCounter)
        mHexPreview = findViewById<TextView>(R.id.forgerHexPreview)
        mTargetDetail = findViewById<TextView>(R.id.forgerTargetDetail)
        mLog = LiveLog(this)

        val target: Target? = System.getCurrentTarget()
        val destination = if (target == null) "Sin objetivo"
            else target.getCommandLineRepresentation()
        findViewById<TextView>(R.id.forgerHeaderSubtitle)
            .setText(destination + " · Paquetes")
        findViewById<TextView>(R.id.forgerDestination).setText(destination)

        if (target == null || target.getType() != Type.ENDPOINT)
            mSendWOL!!.setVisibility(View.GONE)

        mProtocol!!.setAdapter(
            ArrayAdapter<String>(
                this,
                android.R.layout.simple_spinner_item, PROTOCOLS
            )
        )
        mProtocol!!.setSelection(TCP_PROTOCOL)

        BottomNav.setup(
            this, findViewById<View>(R.id.forgerRoot),
            BottomNav.TOOLS, null
        )
        findViewById<View>(R.id.forgerBack).setOnClickListener(object : OnClickListener {
            override fun onClick(v: View) {
                onBackPressed()
            }
        })
        findViewById<View>(R.id.forgerClear).setOnClickListener(object : OnClickListener {
            override fun onClick(v: View) {
                if (mRunning)
                    return
                mBinaryData = null
                mData!!.setText("")
                mResponse!!.setText("")
                setState("● Listo", true)
                refreshPreview()
                if (mLog != null)
                    mLog!!.log("Petición y respuesta limpiadas.")
            }
        })
        mChipTcp!!.setOnClickListener(object : OnClickListener {
            override fun onClick(v: View) {
                selectProtocol(TCP_PROTOCOL)
            }
        })
        mChipUdp!!.setOnClickListener(object : OnClickListener {
            override fun onClick(v: View) {
                selectProtocol(UDP_PROTOCOL)
            }
        })

        val watcher = object : TextWatcher {
            override fun beforeTextChanged(
                s: CharSequence?, start: Int,
                count: Int, after: Int
            ) {
            }

            override fun onTextChanged(
                s: CharSequence?, start: Int,
                before: Int, count: Int
            ) {
            }

            override fun afterTextChanged(s: Editable?) {
                refreshPreview()
            }
        }
        mData!!.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(
                s: CharSequence?, start: Int,
                count: Int, after: Int
            ) {
            }

            override fun onTextChanged(
                s: CharSequence?, start: Int,
                before: Int, count: Int
            ) {
            }

            override fun afterTextChanged(s: Editable?) {
                // Editar el texto invalida el binario Wake on
                // LAN: se enviara el texto, no el paquete magico.
                if (!mSettingWolText)
                    mBinaryData = null
                refreshPreview()
            }
        })
        mPort!!.addTextChangedListener(watcher)

        mSendButton!!.setOnClickListener(this)
        mSendWOL!!.setOnClickListener(this)
        selectProtocol(TCP_PROTOCOL)
        refreshPreview()
        if (mLog != null)
            mLog!!.log(
                "Listo. Destino: " + destination
                    + " · TCP/UDP."
            )
    }

    private fun selectProtocol(protocol: Int) {
        mProtocol!!.setSelection(protocol)
        val tcp = protocol == TCP_PROTOCOL
        mChipTcp!!.setBackgroundResource(
            if (tcp)
                R.drawable.bg_chip_selected_ui
            else
                R.drawable.bg_design04_chip
        )
        mChipTcp!!.setTextColor(if (tcp) Color.rgb(0x03, 0x15, 0x07) else Color.WHITE)
        mChipUdp!!.setBackgroundResource(
            if (tcp)
                R.drawable.bg_design04_chip
            else
                R.drawable.bg_chip_selected_ui
        )
        mChipUdp!!.setTextColor(if (tcp) Color.WHITE else Color.rgb(0x03, 0x15, 0x07))
        refreshPreview()
    }

    private fun setState(text: String?, ok: Boolean) {
        if (mStateChip == null)
            return
        mStateChip!!.setText(text)
        mStateChip!!.setTextColor(
            if (ok) Color.rgb(0x39, 0xFF, 0x6A)
            else Color.rgb(0xFF, 0xB0, 0x20)
        )
    }

    /** Bytes reales que saldrian ahora: binario WOL o texto UTF-8. */
    private fun currentPayloadBytes(): ByteArray {
        if (mBinaryData != null)
            return mBinaryData!!
        val data = if (mData == null) "" else mData!!.getText().toString()
        return data.toByteArray(StandardCharsets.UTF_8)
    }

    /** Contador, destino:puerto y HEX de los bytes reales. */
    private fun refreshPreview() {
        if (mByteCount == null)
            return
        val bytes = currentPayloadBytes()
        mByteCount!!.setText(bytes.size.toString())
        mPayloadCounter!!.setText(
            bytes.size.toString() + " bytes"
                + (if (mBinaryData != null) " · binario Wake on LAN" else "")
        )
        val target: Target? = System.getCurrentTarget()
        val destination = if (target == null) "Sin objetivo"
            else target.getCommandLineRepresentation()
        val port = mPort!!.getText().toString().trim()
        mTargetDetail!!.setText(
            PROTOCOLS[mProtocol!!.getSelectedItemPosition()]
                + " → " + destination + (if (port.isEmpty()) "" else ":" + port)
        )
        if (bytes.size == 0) {
            mHexPreview!!.setText("—")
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
        mHexPreview!!.setText(hex.toString())
    }

    override fun onClick(v: View) {
        if (v.getId() == R.id.sendWOL) {
            prepareWakeOnLan()
            return
        }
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
        val protocol = mProtocol!!.getSelectedItemPosition()
        val data = mData!!.getText().toString()
        val waitResponse = mWaitResponse!!.isChecked()
        val target: Target? = System.getCurrentTarget()
        var port: Int
        try {
            port = Integer.parseInt(mPort!!.getText().toString().trim())
        } catch (e: Exception) {
            port = -1
        }
        if (target == null) {
            mSendButton!!.setChecked(false)
            ErrorDialog(getString(R.string.error), "Sin objetivo", this)
                .show()
            return
        }
        if (port <= 0 || port > 65535) {
            mSendButton!!.setChecked(false)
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
            mSendButton!!.setChecked(false)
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
        mResponse!!.setText("")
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
                            mResponse!!.setText(received)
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
        mResponse!!.setText("")
        selectProtocol(UDP_PROTOCOL)
        mPort!!.setText("9")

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
        mData!!.setText(hexBuilder.toString())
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
        mSendButton!!.setChecked(false)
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

    companion object {
        private const val TCP_PROTOCOL: Int = 0
        private const val UDP_PROTOCOL: Int = 1
        private val PROTOCOLS: Array<String> = arrayOf("TCP", "UDP")
        private const val SOCKET_TIMEOUT_MS: Int = 10000
        private const val HEX_PREVIEW_MAX_BYTES: Int = 256
    }
}
