package org.csploit.android;

import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.FileProvider;

import org.csploit.android.core.AppLog;
import org.csploit.android.core.PrivateFiles;

import java.io.File;
import java.io.FileInputStream;
import java.io.OutputStream;
import java.util.Locale;

/**
 * Pantalla Registro (desde Ajustes): el registro persistente
 * completo de {@link AppLog} — arranque con hora, navegación,
 * botones, comandos de la terminal, resultados y errores, con
 * secretos redactados. Se puede actualizar, compartir (fichero
 * por FileProvider), exportar a donde elija el usuario (SAF) y
 * borrar con confirmación.
 */
public class LogActivity extends AppCompatActivity {

    private static final int REQUEST_EXPORT = 4101;
    /** Cola mostrada en pantalla; el fichero guarda más. */
    private static final int SHOW_MAX_CHARS = 200000;

    private TextView logText;
    private TextView subtitle;
    private ScrollView logScroll;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
        if (themePrefs.getBoolean("isDark", true))
            setTheme(R.style.DarkTheme);
        else
            setTheme(R.style.AppTheme);
        setContentView(R.layout.app_log);
        if (getSupportActionBar() != null)
            getSupportActionBar().hide();

        logText = findViewById(R.id.appLogText);
        subtitle = findViewById(R.id.appLogSubtitle);
        logScroll = findViewById(R.id.appLogScroll);

        findViewById(R.id.appLogBack).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button("Registro: atrás");
                        finish();
                    }
                });
        findViewById(R.id.appLogRefresh).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button("Registro: Actualizar");
                        refresh();
                    }
                });
        findViewById(R.id.appLogShare).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button("Registro: Compartir");
                        share();
                    }
                });
        findViewById(R.id.appLogExport).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button("Registro: Exportar");
                        export();
                    }
                });
        findViewById(R.id.appLogClear).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button("Registro: Borrar");
                        confirmClear();
                    }
                });

        AppLog.navigation("Registro abierto");
        refresh();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    private void refresh() {
        String text = AppLog.readTail(SHOW_MAX_CHARS);
        logText.setText(text.length() == 0
                ? getString(R.string.ui_app_log_empty) : text);
        subtitle.setText(getString(R.string.ui_app_log_size,
                formatBytes(AppLog.totalBytes())));
        logScroll.post(new Runnable() {
            @Override
            public void run() {
                logScroll.fullScroll(View.FOCUS_DOWN);
            }
        });
    }

    private void share() {
        File export = AppLog.exportFile();
        if (export == null) {
            Toast.makeText(this, R.string.ui_app_log_failed,
                    Toast.LENGTH_SHORT).show();
            AppLog.error("Registro: no se pudo crear el fichero "
                    + "para compartir");
            return;
        }
        try {
            Uri uri = FileProvider.getUriForFile(this,
                    PrivateFiles.FILE_PROVIDER_AUTHORITY, export);
            Intent send = new Intent(Intent.ACTION_SEND);
            send.setType("text/plain");
            send.putExtra(Intent.EXTRA_STREAM, uri);
            send.putExtra(Intent.EXTRA_SUBJECT,
                    getString(R.string.ui_app_log));
            send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(send,
                    getString(R.string.ui_app_log_share)));
            AppLog.result("Registro compartido ("
                    + formatBytes(export.length()) + ")");
        } catch (Exception e) {
            AppLog.error("Registro: compartir falló", e);
            Toast.makeText(this, R.string.ui_app_log_failed,
                    Toast.LENGTH_SHORT).show();
        }
    }

    private void export() {
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_TITLE, "csploit-registro.txt");
        try {
            startActivityForResult(intent, REQUEST_EXPORT);
        } catch (Exception e) {
            AppLog.error("Registro: exportar sin selector "
                    + "disponible", e);
            Toast.makeText(this, R.string.ui_app_log_failed,
                    Toast.LENGTH_SHORT).show();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode,
                                    Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_EXPORT || resultCode != RESULT_OK
                || data == null || data.getData() == null)
            return;
        File export = AppLog.exportFile();
        if (export == null) {
            AppLog.error("Registro: exportar sin fichero");
            return;
        }
        OutputStream out = null;
        FileInputStream in = null;
        try {
            out = getContentResolver().openOutputStream(data.getData());
            in = new FileInputStream(export);
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) > 0)
                out.write(buffer, 0, read);
            out.flush();
            AppLog.result("Registro exportado a "
                    + data.getData() + " ("
                    + formatBytes(export.length()) + ")");
            Toast.makeText(this, R.string.ui_app_log_exported,
                    Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            AppLog.error("Registro: exportar falló", e);
            Toast.makeText(this, R.string.ui_app_log_failed,
                    Toast.LENGTH_SHORT).show();
        } finally {
            try {
                if (in != null)
                    in.close();
            } catch (Exception ignored) {
            }
            try {
                if (out != null)
                    out.close();
            } catch (Exception ignored) {
            }
        }
    }

    private void confirmClear() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.ui_app_log_clear)
                .setMessage(R.string.ui_app_log_clear_msg)
                .setPositiveButton(R.string.yes,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog,
                                                int which) {
                                AppLog.clear();
                                refresh();
                            }
                        })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024)
            return bytes + " B";
        if (bytes < 1024 * 1024)
            return String.format(Locale.US, "%.1f KiB",
                    bytes / 1024.0);
        return String.format(Locale.US, "%.2f MiB",
                bytes / 1048576.0);
    }
}
