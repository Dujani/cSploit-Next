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
package org.csploit.android.plugins;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.TextView;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.ListView;
import android.widget.Toast;

import org.csploit.android.R;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.System;
import org.csploit.android.gui.Console;
import org.csploit.android.gui.LiveLog;
import org.csploit.android.gui.dialogs.ChoiceDialog;
import org.csploit.android.gui.dialogs.ErrorDialog;
import org.csploit.android.gui.dialogs.ListChoiceDialog;
import org.csploit.android.net.Target;
import org.csploit.android.net.metasploit.RPCClient;
import org.csploit.android.net.metasploit.Session;
import org.csploit.android.net.metasploit.ShellSession;

import java.util.ArrayList;

public class Sessions extends Plugin {
	private ListView mListView = null;
  private TextView mStatus = null;
  private android.widget.ProgressBar mProgress = null;
  private LiveLog mLog = null;

  private void setStatus(final String text) {
    runOnUiThread(new Runnable() {
      @Override public void run() {
        if (mStatus != null) mStatus.setText(text);
      }
    });
  }
  private ArrayList<Session> mResults;
  private ArrayAdapter<Session> mAdapter = null;
  private Sessions              UIThread = null;

	public Sessions() {
		super(R.string.sessions, R.string.sessions_desc,

		new Target.Type[] { Target.Type.ENDPOINT, Target.Type.REMOTE },
				R.layout.plugin_sessions_layout, R.drawable.ic_hex_sessions);
	}

  private AdapterView.OnItemLongClickListener longClickListener = new AdapterView.OnItemLongClickListener() {
    @Override
    public boolean onItemLongClick(AdapterView<?> parent, View view, int position, long id) {
      final Session s = mAdapter == null || position < 0
              || position >= mAdapter.getCount() ? null
              : mAdapter.getItem(position);
      if(s == null)
        return true;
      final ArrayList<Integer> availableChoices = new ArrayList<Integer>();
      availableChoices.add(R.string.show_full_description);
      if(s.haveShell())
        availableChoices.add(R.string.open_shell);
      if(s.isMeterpreter()) {
        // Sin sistema operativo detectado getDeviceOS() es null:
        // no se ofrece «borrar registro» (solo Windows) y se dice
        // por qué, en vez de cerrar con NullPointerException.
        Target currentTarget = System.getCurrentTarget();
        String deviceOs = currentTarget == null ? null
                : currentTarget.getDeviceOS();
        if(deviceOs == null || deviceOs.trim().isEmpty())
          Toast.makeText(Sessions.this,
                  R.string.ui_os_not_detected_sessions,
                  Toast.LENGTH_LONG).show();
        else if(deviceOs.toLowerCase(java.util.Locale.ROOT)
                .contains("windows"))
          availableChoices.add(R.string.clear_event_log);
      }
      availableChoices.add(R.string.delete);

      new ListChoiceDialog(R.string.choose_an_option,availableChoices.toArray(new Integer[availableChoices.size()]),Sessions.this, new ChoiceDialog.ChoiceDialogListener() {
        @Override
        public void onChoice(int choice) {
          if(choice < 0 || choice >= availableChoices.size())
            return;
          switch (availableChoices.get(choice)) {
            case R.string.open_shell:
              System.setCurrentSession(s);
              startActivity(new Intent(Sessions.this, Console.class));
              overridePendingTransition(R.anim.fadeout, R.anim.fadein);
              break;
            case R.string.show_full_description:
              String message = s.getDescription() == null ? ""
                      : s.getDescription();
              if(s.getInfo() != null && s.getInfo().length()>0)
                message+= "\n\nInfo:\n"+s.getInfo();
              new ErrorDialog(s.getName(),message,Sessions.this).show();
              break;
            case R.string.clear_event_log:

              ((ShellSession)s).addCommand("clearev", new ShellSession.RpcShellReceiver() {
                @Override
                public void onNewLine(String line) { }

                @Override
                public void onEnd(int exitValue) {
                  Toast.makeText(Sessions.this,getString(R.string.ui_command_returned,exitValue),Toast.LENGTH_LONG).show();
                }

                @Override
                public void onRpcClosed() {
                  Toast.makeText(Sessions.this,R.string.ui_rpc_channel_closed,Toast.LENGTH_LONG).show();
                }

                @Override
                public void onTimedOut() {
                  Toast.makeText(Sessions.this,R.string.ui_command_timed_out,Toast.LENGTH_LONG).show();
                }
              });
              break;
            case R.string.delete:
              s.stopSession();
              Target currentTarget = System.getCurrentTarget();
              if(currentTarget != null
                      && currentTarget.getSessions() != null)
                currentTarget.getSessions().remove(s);
              if(mResults != null)
                mResults.remove(s);
              if(mAdapter != null)
                mAdapter.notifyDataSetChanged();
              break;
          }
        }
      }).show();
      return true;
    }
  };

  private AdapterView.OnItemClickListener clickListener = new AdapterView.OnItemClickListener() {
    @Override
    public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
      Session s = mAdapter == null || position < 0
              || position >= mAdapter.getCount() ? null
              : mAdapter.getItem(position);
      if(s == null)
        return;
      if(s.haveShell()) {
        System.setCurrentSession(s);
        startActivity(new Intent(Sessions.this,Console.class));
        overridePendingTransition(R.anim.fadeout, R.anim.fadein);
      } else {
        longClickListener.onItemLongClick(parent, view, position, id);
      }
    }
  };

	@Override
	public void onCreate(Bundle savedInstanceState) {
		SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
		Boolean isDark = themePrefs.getBoolean("isDark", true);
		if (isDark)
			setTheme(R.style.DarkTheme);
		else
			setTheme(R.style.AppTheme);
		super.onCreate(savedInstanceState);

    UIThread = this;
    mStatus = (TextView) findViewById(R.id.sessionsStatus);
    mProgress = (android.widget.ProgressBar)
            findViewById(R.id.sessionsProgress);
    mLog = new LiveLog(this);

    Target currentTarget = System.getCurrentTarget();
    if(currentTarget == null) {
      setStatus("No hay objetivo seleccionado: vuelve a "
              + "Dispositivos y elige uno.");
      if (mLog != null) mLog.log("Sin objetivo seleccionado.");
      mResults = new ArrayList<Session>();
    } else if(System.getMsfRpc()==null) {
      String msg = getString(R.string.ui_msf_rpc_not_connected)
              + " Las sesiones de Metasploit necesitan el core "
              + "instalado (Actualizaciones) y root/daemon "
              + "activo (Ajustes) para arrancar msfrpcd.";
      setStatus(msg);
      if (mLog != null) mLog.log(msg);
      mResults = currentTarget.getSessions();
      if (mResults == null)
        mResults = new ArrayList<Session>();
    } else {
      setStatus("Objetivo: "
              + currentTarget.getCommandLineRepresentation()
              + "\nConsultando sesiones reales de Metasploit…");
      if (mProgress != null)
        mProgress.setVisibility(android.view.View.VISIBLE);
      if (mLog != null)
        mLog.log("Consultando sesiones de Metasploit para "
                + currentTarget.getCommandLineRepresentation()
                + "…");
      mResults = currentTarget.getSessions();
    }
    if(mResults == null)
      mResults = new ArrayList<Session>();

    mListView = (ListView) findViewById(android.R.id.list);
    mAdapter  = new ArrayAdapter<Session>(this, R.layout.plugin_sessions_list_item, mResults) {
      @Override
      public View getView(int position, View convertView, ViewGroup parent) {
        View row = convertView;
        if (row == null)
          row = LayoutInflater.from(getContext()).inflate(
                  R.layout.plugin_sessions_list_item, parent, false);
        Session session = getItem(position);
        ImageView icon = (ImageView) row.findViewById(R.id.itemIcon);
        TextView title = (TextView) row.findViewById(R.id.itemTitle);
        TextView description = (TextView) row.findViewById(R.id.itemDescription);
        if (session != null) {
          icon.setImageResource(session.getResourceId());
          icon.setColorFilter(null);
          title.setText(session.toString());
        }
        description.setVisibility(View.GONE);
        return row;
      }
    };

    mListView.setAdapter(mAdapter);

    mListView.setOnItemClickListener(clickListener);

    mListView.setOnItemLongClickListener(longClickListener);

    new Thread(new Runnable() {
      @Override
      public void run() {
        if(System.getMsfRpc() != null)
          System.getMsfRpc().updateSessions();
        runOnUiThread(new Runnable() {
          @Override
          public void run() {
            if(isFinishing() || isDestroyed())
              return;
            if (mProgress != null)
              mProgress.setVisibility(android.view.View.INVISIBLE);
            if(mResults == null || mResults.isEmpty()) {
              String msg = getString(R.string.no_opened_sessions)
                      + " Ejecuta antes un exploit desde "
                      + "Vulnerabilidades o comprueba que msfrpcd "
                      + "está activo (core + root/daemon).";
              setStatus(msg);
              if (mLog != null) mLog.log(msg);
            } else {
              setStatus(mResults.size()
                      + " sesión(es) abierta(s). Toca una para "
                      + "abrir su consola; mantén pulsado para "
                      + "más opciones.");
              if (mLog != null)
                mLog.log(mResults.size()
                        + " sesión(es) encontrada(s).");
              mAdapter.notifyDataSetChanged();
            }
          }
        });
      }
    }).start();
	}

  @Override
  public void onRpcChange(RPCClient currentValue) {
    if(UIThread==null)
      return;
    if(this!=UIThread)
      UIThread.onRpcChange(currentValue);
    else if(currentValue == null) {
      String msg = getString(R.string.msfrpc_disconnected);
      setStatus(msg);
      if (mLog != null) mLog.log(msg);
    }
	}

  @Override
  public void onBackPressed() {
    super.onBackPressed();
    overridePendingTransition(R.anim.fadeout, R.anim.fadein);
  }
}