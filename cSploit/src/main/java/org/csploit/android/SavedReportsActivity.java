package org.csploit.android;

import android.content.ActivityNotFoundException;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.FileProvider;

import org.csploit.android.gui.BottomNav;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Informes guardados al exportar desde Herramientas con «Guardar
 * resultados» activo (filesDir/reports/*.txt). Lista real con
 * abrir (contenido), compartir (FileProvider) y borrar con
 * confirmación; sin informes de ejemplo.
 */
public class SavedReportsActivity extends AppCompatActivity {

    private LinearLayout mContainer;
    private TextView mEmpty;
    private TextView mSubtitle;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
        if (themePrefs.getBoolean("isDark", true))
            setTheme(R.style.DarkTheme);
        else
            setTheme(R.style.AppTheme);
        setContentView(R.layout.saved_reports);
        if (getSupportActionBar() != null)
            getSupportActionBar().hide();

        BottomNav.setup(this, findViewById(R.id.savedReportsRoot),
                BottomNav.SETTINGS, null);

        mContainer = findViewById(R.id.savedReportsContainer);
        mEmpty = findViewById(R.id.savedReportsEmpty);
        mSubtitle = findViewById(R.id.savedReportsSubtitle);
        refreshReports();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshReports();
    }

    private List<File> savedReports() {
        List<File> reports = new ArrayList<File>();
        File dir = new File(getFilesDir(), "reports");
        File[] files = dir.listFiles();
        if (files != null)
            for (File file : files)
                if (file.isFile() && file.getName().endsWith(".txt"))
                    reports.add(file);
        Collections.sort(reports, new Comparator<File>() {
            @Override
            public int compare(File a, File b) {
                return Long.compare(b.lastModified(), a.lastModified());
            }
        });
        return reports;
    }

    private void refreshReports() {
        if (mContainer == null)
            return;
        List<File> reports = savedReports();
        mSubtitle.setText(reports.isEmpty()
                ? getString(R.string.ui_saved_reports_desc)
                : getString(R.string.ui_saved_reports_count,
                        reports.size()));
        mEmpty.setVisibility(reports.isEmpty()
                ? View.VISIBLE : View.GONE);
        mContainer.removeAllViews();

        LayoutInflater inflater = LayoutInflater.from(this);
        for (final File report : reports) {
            View card = inflater.inflate(R.layout.saved_report_item,
                    mContainer, false);
            TextView name = card.findViewById(R.id.reportName);
            TextView meta = card.findViewById(R.id.reportMeta);
            name.setText(report.getName());
            String when = DateFormat.getDateTimeInstance(
                    DateFormat.MEDIUM, DateFormat.SHORT)
                    .format(new Date(report.lastModified()));
            meta.setText(when + " · " + formatSize(report.length()));

            card.findViewById(R.id.reportOpen).setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            openReport(report);
                        }
                    });
            card.findViewById(R.id.reportShare).setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            shareReport(report);
                        }
                    });
            card.findViewById(R.id.reportDelete).setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            confirmDelete(report);
                        }
                    });
            mContainer.addView(card);
        }
    }

    private static String formatSize(long bytes) {
        if (bytes < 1024L)
            return bytes + " B";
        if (bytes < 1024L * 1024L)
            return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        return String.format(Locale.US, "%.1f MB",
                bytes / (1024.0 * 1024.0));
    }

    /** Abre el contenido real del informe en un diálogo. */
    private void openReport(File report) {
        String content = readReport(report);
        if (content == null) {
            Toast.makeText(this, R.string.something_went_wrong,
                    Toast.LENGTH_SHORT).show();
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle(report.getName())
                .setMessage(content)
                .setPositiveButton(R.string.ui_close, null)
                .show();
    }

    private String readReport(File report) {
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new InputStreamReader(
                    new FileInputStream(report),
                    StandardCharsets.UTF_8));
            StringBuilder content = new StringBuilder();
            char[] buffer = new char[4096];
            int read;
            // Tope de lectura para el diálogo; el fichero completo
            // se puede compartir tal cual.
            while ((read = reader.read(buffer)) != -1
                    && content.length() < 65536)
                content.append(buffer, 0, read);
            return content.toString();
        } catch (IOException e) {
            return null;
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (IOException e) {
                    // Nada que hacer al cerrar.
                }
            }
        }
    }

    /** Comparte el fichero real con permiso de lectura temporal. */
    private void shareReport(File report) {
        try {
            Uri uri = FileProvider.getUriForFile(this,
                    org.csploit.android.core.PrivateFiles.FILE_PROVIDER_AUTHORITY, report);
            Intent send = new Intent(Intent.ACTION_SEND);
            send.setType("text/plain");
            send.putExtra(Intent.EXTRA_STREAM, uri);
            send.putExtra(Intent.EXTRA_SUBJECT, report.getName());
            send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(send,
                    getString(R.string.ui_report_share)));
        } catch (ActivityNotFoundException | IllegalArgumentException e) {
            Toast.makeText(this, R.string.something_went_wrong,
                    Toast.LENGTH_SHORT).show();
        }
    }

    private void confirmDelete(final File report) {
        new AlertDialog.Builder(this)
                .setTitle(report.getName())
                .setMessage(R.string.ui_report_delete_confirm)
                .setPositiveButton(R.string.delete,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog,
                                                int which) {
                                if (!report.delete())
                                    Toast.makeText(
                                            SavedReportsActivity.this,
                                            R.string.something_went_wrong,
                                            Toast.LENGTH_SHORT).show();
                                refreshReports();
                            }
                        })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }
}
