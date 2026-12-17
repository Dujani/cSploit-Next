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
package org.csploit.android.plugins;

import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.view.View.OnClickListener;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;
import android.widget.ToggleButton;

import org.csploit.android.R;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.System;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.gui.LiveLog;
import org.csploit.android.gui.dialogs.ErrorDialog;
import org.csploit.android.net.Endpoint;
import org.csploit.android.net.Target;
import org.csploit.android.net.Target.Type;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Constructor de paquetes (diseno 04): chips TCP/UDP, destino y
 * puerto reales, payload con contador de bytes y vista previa
 * HEX de los bytes que se van a enviar, respuesta, Wake on LAN
 * para objetivos equipo y registro en vivo. Solo TCP/UDP, que
 * es lo que este plugin envia de verdad; sin ICMP/ARP ni
 * porcentajes inventados.
 */
public class PacketForger extends Plugin implements OnClickListener {
	private static final int TCP_PROTOCOL = 0;
	private static final int UDP_PROTOCOL = 1;
	private static final String[] PROTOCOLS = new String[] { "TCP", "UDP" };
	private static final int SOCKET_TIMEOUT_MS = 10000;
	private static final int HEX_PREVIEW_MAX_BYTES = 256;

	private Spinner mProtocol = null;
	private EditText mPort = null;
	private CheckBox mWaitResponse = null;
	private EditText mData = null;
	private byte[] mBinaryData = null;
	private EditText mResponse = null;
	private ToggleButton mSendButton = null;
	private Button mSendWOL = null;
	private TextView mChipTcp = null;
	private TextView mChipUdp = null;
	private TextView mStateChip = null;
	private TextView mByteCount = null;
	private TextView mPayloadCounter = null;
	private TextView mHexPreview = null;
	private TextView mTargetDetail = null;
	private LiveLog mLog = null;
	private volatile boolean mRunning = false;
	private volatile boolean mUserStopped = false;
	private boolean mSettingWolText = false;
	private Thread mThread = null;
	private Socket mSocket = null;
	private DatagramSocket mUdpSocket = null;

	public PacketForger() {
		super(R.string.packet_forger, R.string.packet_forger_desc,

		new Target.Type[] { Target.Type.ENDPOINT, Target.Type.REMOTE },
				R.layout.plugin_packet_forger, R.drawable.ic_hex_packet_forger);
	}

	@Override
	public void onCreate(Bundle savedInstanceState) {
		SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
		Boolean isDark = themePrefs.getBoolean("isDark", true);
		if (isDark)
			setTheme(R.style.DarkTheme);
		else
			setTheme(R.style.AppTheme);
		super.onCreate(savedInstanceState);

		mProtocol = (Spinner) findViewById(R.id.protocolSpinner);
		mPort = (EditText) findViewById(R.id.portText);
		mWaitResponse = (CheckBox) findViewById(R.id.responseCheckBox);
		mData = (EditText) findViewById(R.id.dataText);
		mResponse = (EditText) findViewById(R.id.responseText);
		mSendButton = (ToggleButton) findViewById(R.id.sendButton);
		mSendWOL = (Button) findViewById(R.id.sendWOL);
		mChipTcp = (TextView) findViewById(R.id.forgerChipTcp);
		mChipUdp = (TextView) findViewById(R.id.forgerChipUdp);
		mStateChip = (TextView) findViewById(R.id.forgerStateChip);
		mByteCount = (TextView) findViewById(R.id.forgerByteCount);
		mPayloadCounter = (TextView) findViewById(R.id.forgerPayloadCounter);
		mHexPreview = (TextView) findViewById(R.id.forgerHexPreview);
		mTargetDetail = (TextView) findViewById(R.id.forgerTargetDetail);
		mLog = new LiveLog(this);

		Target target = System.getCurrentTarget();
		String destination = target == null ? "Sin objetivo"
				: target.getCommandLineRepresentation();
		((TextView) findViewById(R.id.forgerHeaderSubtitle))
				.setText(destination + " · Paquetes");
		((TextView) findViewById(R.id.forgerDestination)).setText(destination);

		if (target == null || target.getType() != Type.ENDPOINT)
			mSendWOL.setVisibility(View.GONE);

		mProtocol.setAdapter(new ArrayAdapter<String>(this,
				android.R.layout.simple_spinner_item, PROTOCOLS));
		mProtocol.setSelection(TCP_PROTOCOL);

		BottomNav.setup(this, findViewById(R.id.forgerRoot),
				BottomNav.TOOLS, null);
		findViewById(R.id.forgerBack).setOnClickListener(new OnClickListener() {
			@Override
			public void onClick(View v) {
				onBackPressed();
			}
		});
		findViewById(R.id.forgerClear).setOnClickListener(new OnClickListener() {
			@Override
			public void onClick(View v) {
				if (mRunning)
					return;
				mBinaryData = null;
				mData.setText("");
				mResponse.setText("");
				setState("● Listo", true);
				refreshPreview();
				if (mLog != null)
					mLog.log("Petición y respuesta limpiadas.");
			}
		});
		mChipTcp.setOnClickListener(new OnClickListener() {
			@Override
			public void onClick(View v) {
				selectProtocol(TCP_PROTOCOL);
			}
		});
		mChipUdp.setOnClickListener(new OnClickListener() {
			@Override
			public void onClick(View v) {
				selectProtocol(UDP_PROTOCOL);
			}
		});

		TextWatcher watcher = new TextWatcher() {
			@Override
			public void beforeTextChanged(CharSequence s, int start,
					int count, int after) {
			}

			@Override
			public void onTextChanged(CharSequence s, int start,
					int before, int count) {
			}

			@Override
			public void afterTextChanged(Editable s) {
				refreshPreview();
			}
		};
		mData.addTextChangedListener(new TextWatcher() {
			@Override
			public void beforeTextChanged(CharSequence s, int start,
					int count, int after) {
			}

			@Override
			public void onTextChanged(CharSequence s, int start,
					int before, int count) {
			}

			@Override
			public void afterTextChanged(Editable s) {
				// Editar el texto invalida el binario Wake on
				// LAN: se enviara el texto, no el paquete magico.
				if (!mSettingWolText)
					mBinaryData = null;
				refreshPreview();
			}
		});
		mPort.addTextChangedListener(watcher);

		mSendButton.setOnClickListener(this);
		mSendWOL.setOnClickListener(this);
		selectProtocol(TCP_PROTOCOL);
		refreshPreview();
		if (mLog != null)
			mLog.log("Listo. Destino: " + destination
					+ " · TCP/UDP.");
	}

	private void selectProtocol(int protocol) {
		mProtocol.setSelection(protocol);
		boolean tcp = protocol == TCP_PROTOCOL;
		mChipTcp.setBackgroundResource(tcp
				? R.drawable.bg_chip_selected_ui
				: R.drawable.bg_design04_chip);
		mChipTcp.setTextColor(tcp ? Color.rgb(0x03, 0x15, 0x07) : Color.WHITE);
		mChipUdp.setBackgroundResource(tcp
				? R.drawable.bg_design04_chip
				: R.drawable.bg_chip_selected_ui);
		mChipUdp.setTextColor(tcp ? Color.WHITE : Color.rgb(0x03, 0x15, 0x07));
		refreshPreview();
	}

	private void setState(String text, boolean ok) {
		if (mStateChip == null)
			return;
		mStateChip.setText(text);
		mStateChip.setTextColor(ok ? Color.rgb(0x39, 0xFF, 0x6A)
				: Color.rgb(0xFF, 0xB0, 0x20));
	}

	/** Bytes reales que saldrian ahora: binario WOL o texto UTF-8. */
	private byte[] currentPayloadBytes() {
		if (mBinaryData != null)
			return mBinaryData;
		String data = mData == null ? "" : mData.getText().toString();
		return data.getBytes(StandardCharsets.UTF_8);
	}

	/** Contador, destino:puerto y HEX de los bytes reales. */
	private void refreshPreview() {
		if (mByteCount == null)
			return;
		byte[] bytes = currentPayloadBytes();
		mByteCount.setText(String.valueOf(bytes.length));
		mPayloadCounter.setText(bytes.length + " bytes"
				+ (mBinaryData != null ? " · binario Wake on LAN" : ""));
		Target target = System.getCurrentTarget();
		String destination = target == null ? "Sin objetivo"
				: target.getCommandLineRepresentation();
		String port = mPort.getText().toString().trim();
		mTargetDetail.setText(PROTOCOLS[mProtocol.getSelectedItemPosition()]
				+ " → " + destination + (port.isEmpty() ? "" : ":" + port));
		if (bytes.length == 0) {
			mHexPreview.setText("—");
			return;
		}
		StringBuilder hex = new StringBuilder();
		int shown = Math.min(bytes.length, HEX_PREVIEW_MAX_BYTES);
		for (int i = 0; i < shown; i++) {
			if (i > 0)
				hex.append(i % 12 == 0 ? '\n' : ' ');
			hex.append(String.format("%02X", bytes[i] & 0xFF));
		}
		if (bytes.length > shown)
			hex.append(" … (+").append(bytes.length - shown).append(" bytes)");
		mHexPreview.setText(hex.toString());
	}

	@Override
	public void onClick(View v) {
		if (v.getId() == R.id.sendWOL) {
			prepareWakeOnLan();
			return;
		}
		if (mRunning) {
			mUserStopped = true;
			if (mLog != null)
				mLog.log("Detención pedida por el usuario…");
			setStoppedState(null);
			setState("○ Detenido", false);
			return;
		}
		startSend();
	}

	private void startSend() {
		final int protocol = mProtocol.getSelectedItemPosition();
		final String data = mData.getText().toString();
		final boolean waitResponse = mWaitResponse.isChecked();
		final Target target = System.getCurrentTarget();
		int port;
		try {
			port = Integer.parseInt(mPort.getText().toString().trim());
		} catch (Exception e) {
			port = -1;
		}
		if (target == null) {
			mSendButton.setChecked(false);
			new ErrorDialog(getString(R.string.error), "Sin objetivo", this)
					.show();
			return;
		}
		if (port <= 0 || port > 65535) {
			mSendButton.setChecked(false);
			setState("● Puerto no válido", false);
			if (mLog != null)
				mLog.log("Puerto no válido: escribe 1-65535.");
			new ErrorDialog(getString(R.string.error),
					getString(R.string.invalid_port), this).show();
			return;
		}
		if (data.isEmpty() && mBinaryData == null) {
			mSendButton.setChecked(false);
			setState("● Payload vacío", false);
			if (mLog != null)
				mLog.log("Payload vacío: nada que enviar.");
			new ErrorDialog(getString(R.string.error),
					getString(R.string.request_empty), this).show();
			return;
		}

		final int sendPort = port;
		final byte[] payload = currentPayloadBytes();
		mResponse.setText("");
		mRunning = true;
		mUserStopped = false;
		setState("● Enviando…", true);
		if (mLog != null)
			mLog.log("Enviando " + PROTOCOLS[protocol] + " a "
					+ target.getCommandLineRepresentation() + ":" + sendPort
					+ " · " + payload.length + " bytes"
					+ (waitResponse ? " · esperando respuesta" : "") + ".");

		mThread = new Thread(new Runnable() {
			@Override
			public void run() {
				String error = null;
				String responseText = null;
				try {
					if (protocol == TCP_PROTOCOL) {
						mSocket = new Socket();
						mSocket.connect(new InetSocketAddress(
								target.getCommandLineRepresentation(),
								sendPort), SOCKET_TIMEOUT_MS);
						mSocket.setSoTimeout(SOCKET_TIMEOUT_MS);
						OutputStream writer = mSocket.getOutputStream();
						writer.write(payload);
						writer.flush();

						if (waitResponse) {
							BufferedReader reader = new BufferedReader(
									new InputStreamReader(
											mSocket.getInputStream(),
											StandardCharsets.UTF_8));
							String line;
							StringBuilder responseBuilder = new StringBuilder();
							while ((line = reader.readLine()) != null)
								responseBuilder.append(line).append("\n");
							responseText = responseBuilder.toString();
							reader.close();
						}
						writer.close();
						mSocket.close();
					} else {
						mUdpSocket = new DatagramSocket();
						mUdpSocket.setSoTimeout(SOCKET_TIMEOUT_MS);
						DatagramPacket packet = new DatagramPacket(payload,
								payload.length, target.getAddress(), sendPort);
						mUdpSocket.send(packet);

						if (waitResponse) {
							byte[] buffer = new byte[4096];
							DatagramPacket response = new DatagramPacket(
									buffer, buffer.length);
							mUdpSocket.receive(response);
							responseText = new String(response.getData(),
									response.getOffset(), response.getLength(),
									StandardCharsets.UTF_8);
						}
						mUdpSocket.close();
					}
				} catch (Exception e) {
					error = e.getMessage() == null
							? e.getClass().getSimpleName() : e.getMessage();
				}

				mBinaryData = null;
				final String errorMessage = error;
				final String received = responseText;
				PacketForger.this.runOnUiThread(new Runnable() {
					public void run() {
						if (mUserStopped) {
							setStoppedState(null);
							setState("○ Detenido", false);
							refreshPreview();
							return;
						}
						if (received != null) {
							mResponse.setText(received);
							if (mLog != null)
								mLog.log("Respuesta recibida: "
										+ received.getBytes(
												StandardCharsets.UTF_8).length
										+ " bytes.");
						}
						if (errorMessage == null) {
							Toast.makeText(PacketForger.this,
									getString(R.string.request_sent),
									Toast.LENGTH_SHORT).show();
							setState(received != null
									? "● Respuesta recibida" : "● Enviado",
									true);
							if (mLog != null)
								mLog.log("Paquete enviado a "
										+ target.getCommandLineRepresentation()
										+ ":" + sendPort + ".");
						} else {
							setState("● Error de envío", false);
							if (mLog != null)
								mLog.log("Error de envío: " + errorMessage);
						}
						setStoppedState(errorMessage);
						refreshPreview();
					}
				});
			}
		}, "packet-forger-send");
		mThread.start();
	}

	private void prepareWakeOnLan() {
		if (mRunning)
			return;
		Target target = System.getCurrentTarget();
		Endpoint endpoint = target == null ? null : target.getEndpoint();
		byte[] mac = endpoint == null ? null : endpoint.getHardware();

		if (mac == null) {
			Toast.makeText(this, getString(R.string.couldnt_send_wol_packet),
					Toast.LENGTH_SHORT).show();
			if (mLog != null)
				mLog.log("Wake on LAN: el objetivo no tiene MAC conocida.");
			return;
		}
		mResponse.setText("");
		selectProtocol(UDP_PROTOCOL);
		mPort.setText("9");

		mBinaryData = new byte[6 + 16 * mac.length];
		for (int i = 0; i < 6; i++)
			mBinaryData[i] = (byte) 0xFF;
		for (int i = 6; i < mBinaryData.length; i += mac.length)
			java.lang.System.arraycopy(mac, 0, mBinaryData, i, mac.length);

		StringBuilder hexBuilder = new StringBuilder();
		for (int i = 0; i < mBinaryData.length; i++)
			hexBuilder.append("\\x").append(
					String.format("%02X", mBinaryData[i] & 0xFF));
		// El texto es solo representacion: el envio usa el
		// binario real guardado en mBinaryData.
		mSettingWolText = true;
		mData.setText(hexBuilder.toString());
		mSettingWolText = false;
		setState("● Wake on LAN listo", true);
		refreshPreview();
		if (mLog != null)
			mLog.log("Wake on LAN preparado para "
					+ endpoint.getHardwareAsString() + ": "
					+ mBinaryData.length + " bytes por UDP/9. "
					+ "Pulsa Enviar.");
		Toast.makeText(this, getString(R.string.customize_wol_port),
				Toast.LENGTH_SHORT).show();
	}

	private void setStoppedState(String errorMessage) {
		mSendButton.setChecked(false);
		mRunning = false;
		// Cerrar los sockets desbloquea el hilo de envio sin
		// recurrir al peligroso Thread.stop().
		try {
			if (mSocket != null)
				mSocket.close();
		} catch (Exception e) {
		}
		try {
			if (mUdpSocket != null)
				mUdpSocket.close();
		} catch (Exception e) {
		}
		mSocket = null;
		mUdpSocket = null;
		mThread = null;

		if (errorMessage != null && !isFinishing())
			new ErrorDialog(getString(R.string.error), errorMessage, this)
					.show();
	}

	@Override
	public void onBackPressed() {
		mUserStopped = true;
		setStoppedState(null);
		super.onBackPressed();
		overridePendingTransition(R.anim.fadeout, R.anim.fadein);
	}
}
