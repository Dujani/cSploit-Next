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
package org.csploit.android.gui.dialogs

import android.content.DialogInterface
import android.view.LayoutInflater
import android.view.View
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import org.csploit.android.BuildConfig
import org.csploit.android.R
import org.csploit.android.core.System
import java.text.DateFormat

class AboutDialog(activity: FragmentActivity) : AlertDialog(activity) {
    init {
        val df = DateFormat.getDateTimeInstance()
        val view: View = LayoutInflater.from(activity)
            .inflate(R.layout.about_dialog, null)
        val tv = view.findViewById(R.id.buildinfo) as TextView
        tv.text = "Built by " + BuildConfig.BUILD_NAME + " on " +
            df.format(BuildConfig.BUILD_TIME)
        setTitle(
            activity.getString(R.string.about_csploit_v_) +
                System.getAppVersionName()
        )
        setIcon(R.drawable.ic_csploit_logo)
        setView(view)

        setButton(
            DialogInterface.BUTTON_POSITIVE, "Ok",
            object : DialogInterface.OnClickListener {
                override fun onClick(dialog: DialogInterface, id: Int) {
                    dialog.dismiss()
                }
            }
        )
    }
}
