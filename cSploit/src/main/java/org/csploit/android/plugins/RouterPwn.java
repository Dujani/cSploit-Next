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

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.widget.Toast;

import org.csploit.android.R;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.System;
import org.csploit.android.gui.dialogs.ErrorDialog;
import org.csploit.android.net.Target;

import androidx.fragment.app.FragmentActivity;

public class RouterPwn extends Plugin{
  public RouterPwn(){
    super(
      R.string.router_pwn,
      R.string.router_pwn_desc,

      new Target.Type[]{Target.Type.ENDPOINT},
      Plugin.NO_LAYOUT,
      R.drawable.ic_hex_router_pwn
    );
  }

  @Override
  public boolean isAllowedTarget(Target target){
    return target.isRouter();
  }


  @Override
  public void onBackPressed() {
    super.onBackPressed();
    overridePendingTransition(R.anim.fadeout, R.anim.fadein);
  }

  @Override
  public void onActionClick(Context context){
    if(context == null)
      return;
    try{
      String uri = "https://routerpwn.com/";
      Intent browser = new Intent(Intent.ACTION_VIEW, Uri.parse(uri));
      // Desde un contexto que no es actividad (p. ej. aplicación)
      // startActivity sin esta flag lanza AndroidRuntimeException
      // y cierra la app; con actividad se abre sobre la tarea actual
      // y al volver se regresa a cSploit.
      if(!(context instanceof Activity))
        browser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);

      context.startActivity(browser);
    }
    catch(ActivityNotFoundException | SecurityException e){
      System.errorLogging(e);
      // Sin cast ciego: el diálogo exige FragmentActivity; con otro
      // contexto se avisa con Toast en vez de cerrar por ClassCast.
      if(context instanceof FragmentActivity)
        new ErrorDialog(context.getString(R.string.error),
            context.getString(R.string.no_activities_for_url),
            (FragmentActivity) context).show();
      else
        Toast.makeText(context, R.string.no_activities_for_url,
            Toast.LENGTH_LONG).show();
    }
  }
}
