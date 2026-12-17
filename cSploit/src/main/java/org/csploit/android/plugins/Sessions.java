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

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.KeyEvent;
import android.view.LayoutInflater;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.csploit.android.R;
import org.csploit.android.core.AppLog;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.System;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.gui.LiveLog;
import org.csploit.android.gui.dialogs.ChoiceDialog;
import org.csploit.android.gui.dialogs.ConfirmDialog;
import org.csploit.android.gui.dialogs.ErrorDialog;
import org.csploit.android.gui.dialogs.ListChoiceDialog;
import org.csploit.android.net.Target;
import org.csploit.android.net.metasploit.RPCClient;
import org.csploit.android.net.metasploit.Session;
import org.csploit.android.net.metasploit.ShellSession;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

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
public class Sessions extends Plugin {

    private TextView mStatus = null;
    private ProgressBar mProgress = null;
    private LiveLog mLog = null;
    private EditText mSearch = null;
    private ImageView mHeroIcon = null;
    private TextView mHeroName = null;
    private TextView mHeroDetail = null;
    private TextView mHeroChip = null;
    private TextView mHeroDuration = null;
    private TextView mCount = null;
    private TextView mSeeAll = null;
    private TextView mEmpty = null;
    private LinearLayout mRows = null;
    private View mListScroll = null;
    private View mExpanded = null;
    private LinearLayout mTabs = null;
    private LinearLayout mSideRows = null;
    private TextView mPrompt = null;
    private TextView mConnected = null;
    private TextView mTypeChip = null;
    private TextView mOutput = null;
    private ScrollView mOutputScroll = null;
    private EditText mInput = null;
    private TextView mSecurityTitle = null;
    private TextView mSecurityDetail = null;
    private TextView mStatDuration = null;
    private TextView mStatCommands = null;
    private TextView mStatOutput = null;
    private TextView mStatState = null;

    private Session mSelected = null;
    private boolean mShowAll = false;
    private boolean mExpandedOpen = false;
    private String mFilterType = null;
    private final Map<String, StringBuilder> mOutputs =
            new HashMap<>();
    private final Map<String, Integer> mCommandCounts =
            new HashMap<>();
    private final Handler mTicker =
            new Handler(Looper.getMainLooper());
    private Sessions UIThread = null;

    private final Runnable mTick = new Runnable() {
        @Override
        public void run() {
            updateDurations();
            mTicker.postDelayed(this, 1000L);
        }
    };

    public Sessions() {
        super(R.string.sessions, R.string.sessions_desc,
                new Target.Type[]{Target.Type.ENDPOINT,
                        Target.Type.REMOTE},
                R.layout.plugin_sessions_layout,
                R.drawable.ic_hex_sessions);
    }

    private void setStatus(final String text) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (mStatus != null)
                    mStatus.setText(text);
            }
        });
    }

    /** Sesiones reales conocidas en todos los objetivos. */
    private List<Session> allSessions() {
        ArrayList<Session> list = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Target target : System.getTargets()) {
            if (target == null || target.getSessions() == null)
                continue;
            for (Session session : target.getSessions()) {
                String key = session.getUuid() != null
                        ? session.getUuid()
                        : "job:" + session.getJobId();
                if (seen.add(key))
                    list.add(session);
            }
        }
        Target current = System.getCurrentTarget();
        if (current != null && current.getSessions() != null) {
            for (Session session : current.getSessions()) {
                String key = session.getUuid() != null
                        ? session.getUuid()
                        : "job:" + session.getJobId();
                if (seen.add(key))
                    list.add(session);
            }
        }
        return list;
    }

    private String sessionKey(Session session) {
        return session.getUuid() != null ? session.getUuid()
                : "job:" + session.getJobId();
    }

    private String sessionName(Session session) {
        Target target = session.getTarget();
        if (target != null)
            return target.toString();
        if (session.getTargetHost() != null)
            return session.getTargetHost();
        return "Sesión " + session.getJobId();
    }

    private String sessionAddress(Session session) {
        String host = session.getHost();
        if (host == null || host.isEmpty())
            host = session.getTargetHost();
        if (host == null || host.isEmpty())
            host = session.getTarget() == null ? "?"
                    : session.getTarget()
                    .getCommandLineRepresentation();
        return session.getPort() > 0
                ? host + ":" + session.getPort() : host;
    }

    private String sessionType(Session session) {
        String type = session.getType();
        return type == null || type.isEmpty()
                ? "Metasploit" : type;
    }

    private int sessionIcon(Session session) {
        Target target = session.getTarget();
        return target == null ? session.getResourceId()
                : target.getDrawableResourceId();
    }

    private String durationText(Session session) {
        long seconds = Math.max(0,
                (java.lang.System.currentTimeMillis()
                        - session.getOpenedAt()) / 1000);
        return String.format(Locale.ROOT, "%02d:%02d:%02d",
                seconds / 3600, (seconds / 60) % 60,
                seconds % 60);
    }

    private boolean matchesSearch(Session session) {
        String query = mSearch == null ? ""
                : mSearch.getText().toString().trim()
                .toLowerCase(Locale.ROOT);
        if (mFilterType != null
                && !sessionType(session)
                .equalsIgnoreCase(mFilterType))
            return false;
        if (query.isEmpty())
            return true;
        String haystack = (sessionName(session) + " "
                + sessionAddress(session) + " "
                + sessionType(session) + " "
                + String.valueOf(session.getDescription()))
                .toLowerCase(Locale.ROOT);
        return haystack.contains(query);
    }

    private void select(Session session, boolean openExpanded) {
        mSelected = session;
        if (session != null)
            System.setCurrentSession(session);
        renderAll();
        if (openExpanded && session != null)
            setExpanded(true);
    }

    private void renderAll() {
        List<Session> all = allSessions();
        if (mSelected != null && !all.contains(mSelected))
            mSelected = null;
        if (mSelected == null && !all.isEmpty())
            mSelected = all.get(0);
        renderHero(all);
        renderRows(all);
        renderExpanded(all);
    }

    private void renderHero(List<Session> all) {
        if (mCount != null)
            mCount.setText(String.valueOf(all.size()));
        if (mSelected == null) {
            Target target = System.getCurrentTarget();
            if (mHeroName != null)
                mHeroName.setText(target == null
                        ? "Sin objetivo" : target.toString());
            if (mHeroDetail != null)
                mHeroDetail.setText(target == null
                        ? "Elige un dispositivo"
                        : target.getCommandLineRepresentation()
                        + " • Sin sesiones");
            if (mHeroChip != null) {
                mHeroChip.setText("Sin sesión");
                mHeroChip.setBackgroundResource(
                        R.drawable.bg_chip_closed_ui);
                mHeroChip.setTextColor(0xFFB9D8C0);
            }
            if (mHeroDuration != null)
                mHeroDuration.setText("00:00:00");
            if (mHeroIcon != null && target != null)
                mHeroIcon.setImageResource(
                        target.getDrawableResourceId());
            return;
        }
        if (mHeroIcon != null)
            mHeroIcon.setImageResource(sessionIcon(mSelected));
        if (mHeroName != null)
            mHeroName.setText(sessionName(mSelected));
        if (mHeroDetail != null)
            mHeroDetail.setText(sessionAddress(mSelected)
                    + " • " + sessionType(mSelected));
        if (mHeroChip != null) {
            boolean active = mSelected.isRunning();
            mHeroChip.setText(active
                    ? "● Sesión activa" : "● Finalizada");
            mHeroChip.setBackgroundResource(active
                    ? R.drawable.bg_chip_open_ui
                    : R.drawable.bg_chip_closed_ui);
            mHeroChip.setTextColor(active
                    ? 0xFF39FF6A : 0xFFB9D8C0);
        }
        if (mHeroDuration != null)
            mHeroDuration.setText(durationText(mSelected));
    }

    private View sessionRow(final Session session,
                            boolean compact) {
        View row = LayoutInflater.from(this).inflate(
                R.layout.plugin_sessions_list_item, null, false);
        ((ImageView) row.findViewById(R.id.itemIcon))
                .setImageResource(sessionIcon(session));
        ((TextView) row.findViewById(R.id.itemTitle))
                .setText(sessionName(session));
        ((TextView) row.findViewById(R.id.itemDescription))
                .setText(compact ? sessionAddress(session)
                        : sessionAddress(session) + " • "
                        + sessionType(session));
        TextView detail =
                (TextView) row.findViewById(R.id.itemDetail);
        String info = session.getInfo();
        if (info == null || info.trim().isEmpty())
            info = session.getDescription();
        detail.setText(info == null ? "" : info.trim());
        detail.setVisibility(compact || info == null
                || info.trim().isEmpty()
                ? View.GONE : View.VISIBLE);
        TextView state =
                (TextView) row.findViewById(R.id.itemState);
        boolean active = session.isRunning();
        state.setText(active ? "● Activa" : "● Finalizada");
        state.setBackgroundResource(active
                ? R.drawable.bg_chip_open_ui
                : R.drawable.bg_chip_closed_ui);
        state.setTextColor(active ? 0xFF39FF6A : 0xFFB9D8C0);
        ((TextView) row.findViewById(R.id.itemDuration))
                .setText(durationText(session));
        if (session == mSelected)
            row.setBackgroundResource(
                    R.drawable.bg_design04_card);
        row.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                select(session, true);
            }
        });
        row.setOnLongClickListener(new View.OnLongClickListener() {
            @Override
            public boolean onLongClick(View v) {
                showSessionOptions(session);
                return true;
            }
        });
        return row;
    }

    private void renderRows(List<Session> all) {
        if (mRows == null)
            return;
        mRows.removeAllViews();
        ArrayList<Session> visible = new ArrayList<>();
        for (Session session : all)
            if (matchesSearch(session))
                visible.add(session);
        int limit = mShowAll ? visible.size()
                : Math.min(4, visible.size());
        for (int i = 0; i < limit; i++)
            mRows.addView(sessionRow(visible.get(i), false));
        if (mSeeAll != null)
            mSeeAll.setText(visible.size() > 4
                    ? (mShowAll ? "Ver menos" : "Ver todas")
                    : "");
        if (mEmpty != null) {
            mEmpty.setVisibility(visible.isEmpty()
                    ? View.VISIBLE : View.GONE);
            mEmpty.setText(all.isEmpty()
                    ? "No hay sesiones abiertas. Ejecuta antes "
                    + "un exploit desde Vulnerabilidades o "
                    + "comprueba que msfrpcd está activo "
                    + "(core + root/daemon)."
                    : "Ninguna sesión coincide con la búsqueda"
                    + (mFilterType == null ? "."
                    : " y el filtro " + mFilterType + "."));
        }
    }

    private String promptOf(Session session) {
        String user = session.getUsername();
        if (user == null || user.trim().isEmpty())
            user = sessionType(session);
        return user + "@" + sessionName(session) + ":~#";
    }

    private StringBuilder outputOf(Session session) {
        String key = sessionKey(session);
        StringBuilder output = mOutputs.get(key);
        if (output == null) {
            output = new StringBuilder();
            output.append("Sesión Metasploit #")
                    .append(session.getJobId())
                    .append(" · ").append(sessionType(session))
                    .append("\nObjetivo: ")
                    .append(sessionName(session)).append(" (")
                    .append(sessionAddress(session)).append(")");
            if (session.getDescription() != null
                    && !session.getDescription().trim().isEmpty())
                output.append("\n").append(
                        session.getDescription().trim());
            if (session.getInfo() != null
                    && !session.getInfo().trim().isEmpty())
                output.append("\n").append(
                        session.getInfo().trim());
            if (session.getExploit() != null)
                output.append("\nExploit: ").append(
                        session.getExploit().getName());
            if (session.getPayload() != null)
                output.append("\nPayload: ").append(
                        session.getPayload().getName());
            output.append(System.getMsfRpc() != null
                    ? "\nConectado vía msfrpcd.\n"
                    : "\nSin conexión RPC con msfrpcd.\n");
            if (!session.haveShell())
                output.append("Esta sesión no expone shell: "
                        + "la consola es de solo lectura.\n");
            output.append("\n").append(promptOf(session))
                    .append(' ');
            mOutputs.put(key, output);
        }
        return output;
    }

    private void renderExpanded(List<Session> all) {
        if (mTabs != null) {
            mTabs.removeAllViews();
            for (final Session session : all) {
                LinearLayout tab = new LinearLayout(this);
                tab.setOrientation(LinearLayout.HORIZONTAL);
                tab.setGravity(android.view.Gravity.CENTER_VERTICAL);
                boolean selected = session == mSelected;
                tab.setBackgroundResource(selected
                        ? R.drawable.bg_chip_filter_selected_ui
                        : R.drawable.bg_design04_chip);
                tab.setPadding(22, 12, 14, 12);
                LinearLayout.LayoutParams params =
                        new LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams
                                        .WRAP_CONTENT,
                                LinearLayout.LayoutParams
                                        .WRAP_CONTENT);
                params.rightMargin = 16;
                tab.setLayoutParams(params);
                TextView label = new TextView(this);
                label.setText(sessionName(session) + "\n"
                        + sessionAddress(session));
                label.setTextColor(selected
                        ? 0xFF031507 : 0xFFFFFFFF);
                label.setTextSize(12);
                label.setTypeface(null,
                        android.graphics.Typeface.BOLD);
                tab.addView(label);
                TextView close = new TextView(this);
                close.setText("  ×");
                close.setTextColor(selected
                        ? 0xFF031507 : 0xFFB9D8C0);
                close.setTextSize(16);
                close.setPadding(10, 4, 6, 4);
                close.setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                confirmClose(session);
                            }
                        });
                tab.addView(close);
                tab.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        select(session, false);
                    }
                });
                mTabs.addView(tab);
            }
            TextView add = new TextView(this);
            add.setText("+");
            add.setTextColor(0xFFFFFFFF);
            add.setTextSize(22);
            add.setGravity(android.view.Gravity.CENTER);
            add.setPadding(16, 10, 16, 10);
            add.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    showNewConnection();
                }
            });
            mTabs.addView(add);
        }
        if (mSideRows != null) {
            mSideRows.removeAllViews();
            for (Session session : all)
                mSideRows.addView(sessionRow(session, true));
        }
        if (mSelected == null) {
            if (mPrompt != null)
                mPrompt.setText("Sin sesión seleccionada");
            if (mConnected != null) {
                mConnected.setText("● Sin conexión");
                mConnected.setTextColor(0xFFB9D8C0);
            }
            if (mOutput != null)
                mOutput.setText("No hay sesiones abiertas de "
                        + "Metasploit.\nEjecuta antes un exploit "
                        + "desde Vulnerabilidades o comprueba "
                        + "que msfrpcd está activo "
                        + "(core + root/daemon).");
            updateStats();
            return;
        }
        if (mPrompt != null)
            mPrompt.setText(promptOf(mSelected));
        boolean connected = mSelected.isRunning()
                && System.getMsfRpc() != null;
        if (mConnected != null) {
            mConnected.setText(connected
                    ? "● Conectado" : "● Sin conexión");
            mConnected.setTextColor(connected
                    ? 0xFF39FF6A : 0xFFFFB020);
        }
        if (mTypeChip != null)
            mTypeChip.setText(sessionType(mSelected)
                    + (mSelected.getPort() > 0
                    ? " :" + mSelected.getPort() : ""));
        if (mSecurityTitle != null) {
            String type = sessionType(mSelected)
                    .toLowerCase(Locale.ROOT);
            mSecurityTitle.setText(type.contains("ssh")
                    ? "Conexión cifrada SSH"
                    : "Sesión Metasploit");
        }
        if (mSecurityDetail != null)
            mSecurityDetail.setText(System.getMsfRpc() != null
                    ? "msfrpcd · " + sessionType(mSelected)
                    : "Sin RPC · core/root");
        if (mOutput != null)
            mOutput.setText(outputOf(mSelected).toString());
        if (mInput != null) {
            mInput.setEnabled(mSelected.haveShell()
                    && connected);
            mInput.setHint(mSelected.haveShell()
                    ? "Escribe un comando…"
                    : "Sesión sin shell");
        }
        updateStats();
        scrollOutput();
    }

    private void updateStats() {
        if (mSelected == null) {
            if (mStatDuration != null)
                mStatDuration.setText("00:00:00");
            if (mStatCommands != null)
                mStatCommands.setText("0 ejecutados");
            if (mStatOutput != null)
                mStatOutput.setText("0 B");
            if (mStatState != null)
                mStatState.setText("Sin sesión");
            return;
        }
        String key = sessionKey(mSelected);
        Integer commands = mCommandCounts.get(key);
        StringBuilder output = mOutputs.get(key);
        int bytes = output == null ? 0
                : output.toString().getBytes(
                java.nio.charset.StandardCharsets.UTF_8).length;
        if (mStatDuration != null)
            mStatDuration.setText(durationText(mSelected));
        if (mStatCommands != null)
            mStatCommands.setText((commands == null
                    ? 0 : commands) + " ejecutados");
        if (mStatOutput != null)
            mStatOutput.setText(bytes < 1024
                    ? bytes + " B"
                    : String.format(Locale.ROOT, "%.1f KB",
                    bytes / 1024f));
        if (mStatState != null)
            mStatState.setText(mSelected.isRunning()
                    ? "Sesión activa" : "Finalizada");
    }

    private void updateDurations() {
        if (mSelected != null) {
            if (mHeroDuration != null)
                mHeroDuration.setText(durationText(mSelected));
            if (mStatDuration != null)
                mStatDuration.setText(durationText(mSelected));
        }
    }

    private void scrollOutput() {
        if (mOutputScroll != null)
            mOutputScroll.post(new Runnable() {
                @Override
                public void run() {
                    mOutputScroll.fullScroll(View.FOCUS_DOWN);
                }
            });
    }

    private void setExpanded(boolean open) {
        mExpandedOpen = open;
        if (mListScroll != null)
            mListScroll.setVisibility(open
                    ? View.GONE : View.VISIBLE);
        if (mExpanded != null)
            mExpanded.setVisibility(open
                    ? View.VISIBLE : View.GONE);
        if (open) {
            renderAll();
            if (mInput != null && mInput.isEnabled())
                mInput.requestFocus();
        }
    }

    private void appendOutput(final Session session,
                              final String text) {
        outputOf(session).append(text);
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (session == mSelected && mOutput != null) {
                    mOutput.setText(
                            outputOf(session).toString());
                    scrollOutput();
                }
                updateStats();
            }
        });
    }

    private void sendCommand() {
        if (mSelected == null || mInput == null)
            return;
        final Session session = mSelected;
        final String command = mInput.getText().toString().trim();
        if (command.isEmpty())
            return;
        if (!(session instanceof ShellSession)
                || !session.haveShell()) {
            Toast.makeText(this,
                    "Esta sesión no expone shell.",
                    Toast.LENGTH_LONG).show();
            return;
        }
        mInput.setText("");
        String key = sessionKey(session);
        Integer count = mCommandCounts.get(key);
        mCommandCounts.put(key, count == null ? 1 : count + 1);
        appendOutput(session, command + "\n");
        if (mLog != null)
            mLog.log("Comando en sesión #"
                    + session.getJobId() + ": " + command);
        AppLog.log("CONSOLA", "Comando en sesión Metasploit #"
                + session.getJobId() + " de "
                + sessionName(session));
        ((ShellSession) session).addCommand(command,
                new ShellSession.RpcShellReceiver() {
                    @Override
                    public void onNewLine(String line) {
                        appendOutput(session, line + "\n");
                    }

                    @Override
                    public void onEnd(int exitValue) {
                        appendOutput(session,
                                promptOf(session) + " ");
                        if (exitValue != 0)
                            runOnUiThread(new Runnable() {
                                @Override
                                public void run() {
                                    Toast.makeText(Sessions.this,
                                            getString(R.string
                                                    .ui_command_returned,
                                                    exitValue),
                                            Toast.LENGTH_LONG)
                                            .show();
                                }
                            });
                    }

                    @Override
                    public void onRpcClosed() {
                        appendOutput(session,
                                "\n[RPC cerrado]\n"
                                        + promptOf(session)
                                        + " ");
                        setStatus(getString(R.string
                                .ui_rpc_channel_closed));
                    }

                    @Override
                    public void onTimedOut() {
                        appendOutput(session,
                                "\n[Comando agotado]\n"
                                        + promptOf(session)
                                        + " ");
                        setStatus(getString(R.string
                                .ui_command_timed_out));
                    }
                });
        updateStats();
    }

    private void confirmClose(final Session session) {
        if (session == null)
            return;
        new ConfirmDialog("Cerrar sesión",
                "¿Cerrar la sesión de " + sessionName(session)
                        + " (" + sessionAddress(session) + ")?",
                this, new ConfirmDialog.ConfirmDialogListener() {
            @Override
            public void onConfirm() {
                closeSession(session);
            }

            @Override
            public void onCancel() {
            }
        }).show();
    }

    private void closeSession(Session session) {
        session.stopSession();
        for (Target target : System.getTargets())
            if (target.getSessions() != null)
                target.getSessions().remove(session);
        Target current = System.getCurrentTarget();
        if (current != null && current.getSessions() != null)
            current.getSessions().remove(session);
        if (mSelected == session)
            mSelected = null;
        String msg = "Sesión cerrada: " + sessionName(session);
        setStatus(msg);
        if (mLog != null)
            mLog.log(msg);
        AppLog.log("CONSOLA", msg);
        renderAll();
    }

    private void showSessionOptions(final Session session) {
        final ArrayList<Integer> choices = new ArrayList<>();
        choices.add(R.string.show_full_description);
        if (session.haveShell())
            choices.add(R.string.open_shell);
        if (session.isMeterpreter()) {
            Target currentTarget = System.getCurrentTarget();
            String deviceOs = currentTarget == null ? null
                    : currentTarget.getDeviceOS();
            if (deviceOs == null || deviceOs.trim().isEmpty())
                Toast.makeText(this,
                        R.string.ui_os_not_detected_sessions,
                        Toast.LENGTH_LONG).show();
            else if (deviceOs.toLowerCase(Locale.ROOT)
                    .contains("windows"))
                choices.add(R.string.clear_event_log);
        }
        choices.add(R.string.delete);
        new ListChoiceDialog(R.string.choose_an_option,
                choices.toArray(new Integer[choices.size()]),
                this, new ChoiceDialog.ChoiceDialogListener() {
            @Override
            public void onChoice(int choice) {
                if (choice < 0 || choice >= choices.size())
                    return;
                switch (choices.get(choice)) {
                    case R.string.open_shell:
                        select(session, true);
                        break;
                    case R.string.show_full_description:
                        String message =
                                session.getDescription() == null
                                        ? "" : session
                                        .getDescription();
                        if (session.getInfo() != null
                                && session.getInfo().length() > 0)
                            message += "\n\nInfo:\n"
                                    + session.getInfo();
                        new ErrorDialog(sessionName(session),
                                message, Sessions.this).show();
                        break;
                    case R.string.clear_event_log:
                        ((ShellSession) session).addCommand(
                                "clearev",
                                new ShellSession
                                        .RpcShellReceiver() {
                                    @Override
                                    public void onNewLine(
                                            String line) {
                                    }

                                    @Override
                                    public void onEnd(
                                            int exitValue) {
                                        Toast.makeText(
                                                Sessions.this,
                                                getString(R.string
                                                        .ui_command_returned,
                                                        exitValue),
                                                Toast.LENGTH_LONG)
                                                .show();
                                    }

                                    @Override
                                    public void onRpcClosed() {
                                        Toast.makeText(
                                                Sessions.this,
                                                R.string
                                                        .ui_rpc_channel_closed,
                                                Toast.LENGTH_LONG)
                                                .show();
                                    }

                                    @Override
                                    public void onTimedOut() {
                                        Toast.makeText(
                                                Sessions.this,
                                                R.string
                                                        .ui_command_timed_out,
                                                Toast.LENGTH_LONG)
                                                .show();
                                    }
                                });
                        break;
                    case R.string.delete:
                        confirmClose(session);
                        break;
                    default:
                        break;
                }
            }
        }).show();
    }

    private void showNewConnection() {
        final String[] options = {
                "Actualizar sesiones de Metasploit",
                "Buscar vulnerabilidades del objetivo",
                "Estado de msfrpcd"};
        new ListChoiceDialog("Nueva conexión", options, this,
                new ChoiceDialog.ChoiceDialogListener() {
                    @Override
                    public void onChoice(int choice) {
                        if (choice == 0) {
                            refreshSessions();
                        } else if (choice == 1) {
                            startActivity(new Intent(
                                    Sessions.this,
                                    ExploitFinder.class));
                            overridePendingTransition(
                                    R.anim.fadeout, R.anim.fadein);
                        } else if (choice == 2) {
                            String msg = System.getMsfRpc() == null
                                    ? getString(R.string
                                    .ui_msf_rpc_not_connected)
                                    + " Instala el core en "
                                    + "Actualizaciones y activa "
                                    + "root/daemon en Ajustes."
                                    : "msfrpcd conectado: "
                                    + allSessions().size()
                                    + " sesión(es) abierta(s).";
                            new ErrorDialog("Estado de msfrpcd",
                                    msg, Sessions.this).show();
                        }
                    }
                }).show();
    }

    private void refreshSessions() {
        if (System.getMsfRpc() == null) {
            String msg = getString(R.string
                    .ui_msf_rpc_not_connected)
                    + " Las sesiones de Metasploit necesitan el "
                    + "core instalado (Actualizaciones) y "
                    + "root/daemon activo (Ajustes) para "
                    + "arrancar msfrpcd.";
            setStatus(msg);
            if (mLog != null)
                mLog.log(msg);
            renderAll();
            return;
        }
        Target target = System.getCurrentTarget();
        setStatus("Consultando sesiones reales de Metasploit"
                + (target == null ? "…"
                : " para " + target
                .getCommandLineRepresentation() + "…"));
        if (mProgress != null)
            mProgress.setVisibility(View.VISIBLE);
        new Thread(new Runnable() {
            @Override
            public void run() {
                System.getMsfRpc().updateSessions();
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || isDestroyed())
                            return;
                        if (mProgress != null)
                            mProgress.setVisibility(
                                    View.INVISIBLE);
                        List<Session> all = allSessions();
                        if (all.isEmpty()) {
                            String msg = getString(R.string
                                    .no_opened_sessions)
                                    + " Ejecuta antes un exploit "
                                    + "desde Vulnerabilidades o "
                                    + "comprueba que msfrpcd está "
                                    + "activo (core + root/daemon).";
                            setStatus(msg);
                            if (mLog != null)
                                mLog.log(msg);
                        } else {
                            setStatus(all.size()
                                    + " sesión(es) abierta(s). "
                                    + "Toca una para abrir su "
                                    + "consola; mantén pulsado "
                                    + "para más opciones.");
                            if (mLog != null)
                                mLog.log(all.size()
                                        + " sesión(es) "
                                        + "encontrada(s).");
                        }
                        renderAll();
                    }
                });
            }
        }, "sessions-refresh").start();
    }

    @Override
    public void onCreate(Bundle savedInstanceState) {
        SharedPreferences themePrefs =
                getSharedPreferences("THEME", 0);
        if (themePrefs.getBoolean("isDark", true))
            setTheme(R.style.DarkTheme);
        else
            setTheme(R.style.AppTheme);
        super.onCreate(savedInstanceState);

        UIThread = this;
        mStatus = (TextView) findViewById(R.id.sessionsStatus);
        mProgress = (ProgressBar) findViewById(
                R.id.sessionsProgress);
        mLog = new LiveLog(this);
        mSearch = (EditText) findViewById(R.id.sessionsSearch);
        mHeroIcon = (ImageView) findViewById(
                R.id.sessionsHeroIcon);
        mHeroName = (TextView) findViewById(
                R.id.sessionsHeroName);
        mHeroDetail = (TextView) findViewById(
                R.id.sessionsHeroDetail);
        mHeroChip = (TextView) findViewById(
                R.id.sessionsHeroChip);
        mHeroDuration = (TextView) findViewById(
                R.id.sessionsHeroDuration);
        mCount = (TextView) findViewById(R.id.sessionsCount);
        mSeeAll = (TextView) findViewById(R.id.sessionsSeeAll);
        mEmpty = (TextView) findViewById(R.id.sessionsEmpty);
        mRows = (LinearLayout) findViewById(R.id.sessionsRows);
        mListScroll = findViewById(R.id.sessionsListScroll);
        mExpanded = findViewById(R.id.sessionsExpanded);
        mTabs = (LinearLayout) findViewById(R.id.sessionsTabs);
        mSideRows = (LinearLayout) findViewById(
                R.id.sessionsSideRows);
        mPrompt = (TextView) findViewById(R.id.sessionsPrompt);
        mConnected = (TextView) findViewById(
                R.id.sessionsConnected);
        mTypeChip = (TextView) findViewById(
                R.id.sessionsTypeChip);
        mOutput = (TextView) findViewById(R.id.sessionsOutput);
        mOutputScroll = (ScrollView) findViewById(
                R.id.sessionsOutputScroll);
        mInput = (EditText) findViewById(R.id.sessionsInput);
        mSecurityTitle = (TextView) findViewById(
                R.id.sessionsSecurityTitle);
        mSecurityDetail = (TextView) findViewById(
                R.id.sessionsSecurityDetail);
        mStatDuration = (TextView) findViewById(
                R.id.sessionsStatDuration);
        mStatCommands = (TextView) findViewById(
                R.id.sessionsStatCommands);
        mStatOutput = (TextView) findViewById(
                R.id.sessionsStatOutput);
        mStatState = (TextView) findViewById(
                R.id.sessionsStatState);

        View root = findViewById(R.id.sessionsRoot);
        if (root != null)
            BottomNav.setup(this, root, BottomNav.TOOLS, null);
        bindClick(R.id.sessionsBack, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onBackPressed();
            }
        });
        bindClick(R.id.sessionsAdd, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showNewConnection();
            }
        });
        bindClick(R.id.sessionsAddExpanded,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showNewConnection();
                    }
                });
        bindClick(R.id.sessionsNewConnection,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showNewConnection();
                    }
                });
        bindClick(R.id.sessionsNewSession,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showNewConnection();
                    }
                });
        bindClick(R.id.sessionsMenu, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showNewConnection();
            }
        });
        bindClick(R.id.sessionsFilter, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showTypeFilter();
            }
        });
        bindClick(R.id.sessionsOpenConsole,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        if (mSelected == null) {
                            Toast.makeText(Sessions.this,
                                    "No hay sesión que abrir: "
                                            + "conecta un "
                                            + "dispositivo primero.",
                                    Toast.LENGTH_LONG).show();
                            showNewConnection();
                            return;
                        }
                        setExpanded(true);
                    }
                });
        bindClick(R.id.sessionsClose, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (mSelected == null) {
                    Toast.makeText(Sessions.this,
                            "No hay sesión que cerrar.",
                            Toast.LENGTH_SHORT).show();
                    return;
                }
                confirmClose(mSelected);
            }
        });
        bindClick(R.id.sessionsCollapse,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        setExpanded(false);
                    }
                });
        bindClick(R.id.sessionsSend, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                sendCommand();
            }
        });
        bindClick(R.id.sessionsCopy, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                ClipboardManager clipboard =
                        (ClipboardManager) getSystemService(
                                Context.CLIPBOARD_SERVICE);
                if (clipboard != null && mOutput != null) {
                    clipboard.setPrimaryClip(ClipData
                            .newPlainText("Consola remota",
                                    mOutput.getText()));
                    Toast.makeText(Sessions.this,
                            "Salida copiada.",
                            Toast.LENGTH_SHORT).show();
                }
            }
        });
        bindClick(R.id.sessionsConsoleMenu,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showConsoleOptions();
                    }
                });
        if (mSeeAll != null)
            mSeeAll.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    mShowAll = !mShowAll;
                    renderAll();
                }
            });
        if (mSearch != null)
            mSearch.addTextChangedListener(new TextWatcher() {
                @Override
                public void beforeTextChanged(CharSequence s,
                                              int start,
                                              int count,
                                              int after) {
                }

                @Override
                public void onTextChanged(CharSequence s,
                                          int start, int before,
                                          int count) {
                    renderRows(allSessions());
                }

                @Override
                public void afterTextChanged(Editable s) {
                }
            });
        if (mInput != null) {
            mInput.setOnEditorActionListener(
                    new TextView.OnEditorActionListener() {
                        @Override
                        public boolean onEditorAction(
                                TextView v, int actionId,
                                KeyEvent event) {
                            if (actionId
                                    == EditorInfo.IME_ACTION_SEND
                                    || actionId
                                    == EditorInfo.IME_ACTION_DONE) {
                                sendCommand();
                                return true;
                            }
                            return false;
                        }
                    });
            mInput.setOnKeyListener(new View.OnKeyListener() {
                @Override
                public boolean onKey(View v, int keyCode,
                                     KeyEvent event) {
                    if (event.getAction()
                            == KeyEvent.ACTION_DOWN
                            && keyCode
                            == KeyEvent.KEYCODE_ENTER) {
                        sendCommand();
                        return true;
                    }
                    return false;
                }
            });
        }

        Target currentTarget = System.getCurrentTarget();
        if (currentTarget == null) {
            setStatus("No hay objetivo seleccionado: vuelve a "
                    + "Dispositivos y elige uno.");
            if (mLog != null)
                mLog.log("Sin objetivo seleccionado.");
            renderAll();
        } else {
            renderAll();
            refreshSessions();
        }
        mTicker.post(mTick);
    }

    private void bindClick(int id, View.OnClickListener listener) {
        View view = findViewById(id);
        if (view != null)
            view.setOnClickListener(listener);
    }

    private void showTypeFilter() {
        Set<String> types = new HashSet<>();
        for (Session session : allSessions())
            types.add(sessionType(session));
        final ArrayList<String> options = new ArrayList<>();
        options.add("Todas");
        options.addAll(types);
        new ListChoiceDialog("Filtrar sesiones",
                options.toArray(new String[options.size()]),
                this, new ChoiceDialog.ChoiceDialogListener() {
            @Override
            public void onChoice(int choice) {
                mFilterType = choice <= 0
                        ? null : options.get(choice);
                if (mLog != null)
                    mLog.log("Filtro de sesiones: "
                            + (mFilterType == null
                            ? "Todas" : mFilterType));
                renderRows(allSessions());
            }
        }).show();
    }

    private void showConsoleOptions() {
        final String[] options = {
                "Limpiar salida", "Descripción de la sesión",
                "Cerrar sesión", "Volver a sesiones"};
        new ListChoiceDialog("Consola remota", options, this,
                new ChoiceDialog.ChoiceDialogListener() {
                    @Override
                    public void onChoice(int choice) {
                        if (choice == 0 && mSelected != null) {
                            mOutputs.remove(
                                    sessionKey(mSelected));
                            renderExpanded(allSessions());
                        } else if (choice == 1
                                && mSelected != null) {
                            showSessionOptions(mSelected);
                        } else if (choice == 2
                                && mSelected != null) {
                            confirmClose(mSelected);
                        } else if (choice == 3) {
                            setExpanded(false);
                        }
                    }
                }).show();
    }

    @Override
    protected void onDestroy() {
        mTicker.removeCallbacks(mTick);
        super.onDestroy();
    }

    @Override
    public void onRpcChange(RPCClient currentValue) {
        if (UIThread == null)
            return;
        if (this != UIThread)
            UIThread.onRpcChange(currentValue);
        else if (currentValue == null) {
            String msg = getString(R.string.msfrpc_disconnected);
            setStatus(msg);
            if (mLog != null)
                mLog.log(msg);
            renderAll();
        } else {
            refreshSessions();
        }
    }

    @Override
    public void onBackPressed() {
        if (mExpandedOpen) {
            setExpanded(false);
            return;
        }
        super.onBackPressed();
        overridePendingTransition(R.anim.fadeout, R.anim.fadein);
    }
}
