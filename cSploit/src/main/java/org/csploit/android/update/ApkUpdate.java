package org.csploit.android.update;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;

import androidx.core.content.FileProvider;

import org.csploit.android.BuildConfig;
import org.csploit.android.R;
import org.csploit.android.core.Logger;
import org.csploit.android.core.System;

import java.io.File;

/**
 * an APK update
 */
public class ApkUpdate extends Update {

  /** Debe coincidir con android:authorities del FileProvider del manifiesto. */
  public static final String FILE_PROVIDER_AUTHORITY =
          BuildConfig.APPLICATION_ID + ".fileprovider";

  // Update es Serializable y viaja en intents: el Context no debe viajar.
  private transient Context mContext;

  public ApkUpdate(Context context, String url, String version) {
    this.url = url;
    this.version = version;
    this.mContext = context;
    name = assetNameFor(url,
            String.format("cSploit-%s.apk", version));
    path = privateDownloadPath(context, name);
    manifestUrl = manifestUrlFor(url);
    prompt = String.format(context.getString(R.string.new_apk_found), version);
  }

  public void setContext(Context context) {
    this.mContext = context;
  }

  @Override
  public boolean haveIntent() {
    return true;
  }

  public Intent buildIntent(Context context) {
    Intent intent = new Intent(Intent.ACTION_VIEW);
    File apk = new File(path);
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
      // API >= 24: Uri.fromFile lanza FileUriExposedException; usar
      // FileProvider con permiso de lectura temporal para el instalador.
      Context ctx = context != null ? context : mContext;
      if (ctx == null)
        ctx = System.getContext();
      if (ctx != null) {
        Uri uri = FileProvider.getUriForFile(ctx, FILE_PROVIDER_AUTHORITY, apk);
        intent.setDataAndType(uri, "application/vnd.android.package-archive");
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
      } else {
        Logger.error("ApkUpdate: no context available for FileProvider");
        intent.setType("application/vnd.android.package-archive");
      }
    } else {
      // Solo API < 24: fallback historico.
      intent.setDataAndType(Uri.fromFile(apk),
              "application/vnd.android.package-archive");
    }
    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    return intent;
  }

  @Override
  public Intent buildIntent() {
    // Llamantes sin Context (UpdateService): transient o System.getContext().
    return buildIntent(mContext != null ? mContext : System.getContext());
  }
}
