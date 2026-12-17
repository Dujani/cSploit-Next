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
package org.csploit.android.core

import android.content.Context
import android.os.Bundle
import android.view.MenuItem
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.runtime.Composable
import java.util.Arrays
import org.csploit.android.R
import org.csploit.android.gui.BrandHeader
import org.csploit.android.net.Target
import org.csploit.android.net.metasploit.RPCClient
import org.csploit.android.ui.compose.CSploitTheme

abstract class Plugin(
    nameStringId: Int,
    descStringId: Int,
    allowedTargetTypes: Array<Target.Type>?,
    layoutId: Int,
    iconResourceId: Int
) : AppCompatActivity() {

    private var mNameStringId: Int = -1
    private var mDescriptionStringId: Int = -1
    private var mAllowedTargetTypes: Array<Target.Type>? = null
    private var mLayoutId: Int = 0
    private var mIconId: Int = 0

    @JvmField
    protected var mProcess: Child? = null

    init {
        mNameStringId = nameStringId
        mDescriptionStringId = descStringId

        mAllowedTargetTypes = Arrays.copyOf(allowedTargetTypes, allowedTargetTypes!!.size)
        mLayoutId = layoutId
        mIconId = iconResourceId
    }

    constructor(
        nameStringId: Int,
        descStringId: Int,
        allowedTargetTypes: Array<Target.Type>?,
        layoutId: Int
    ) : this(nameStringId, descStringId, allowedTargetTypes, layoutId, R.drawable.ic_hex_plugin)

    open fun getName(): Int {
        return mNameStringId
    }

    open fun getDescription(): Int {
        return mDescriptionStringId
    }

    open fun getAllowedTargetTypes(): Array<Target.Type> {
        return Arrays.copyOf(mAllowedTargetTypes, mAllowedTargetTypes!!.size)
    }

    open fun getIconResourceId(): Int {
        return mIconId
    }

    open fun isAllowedTarget(target: Target?): Boolean {
        for (type in mAllowedTargetTypes!!)
            if (type == target!!.getType())
                return true

        return false
    }

    open fun hasLayoutToShow(): Boolean {
        return mLayoutId != -1 || hasComposeContent()
    }

    /**
     * Plugins migrados a Compose puro: devuelven true, pasan
     * NO_LAYOUT como layoutId y dibujan en [ComposeContent].
     * Los no migrados conservan su layout XML tal cual.
     */
    open fun hasComposeContent(): Boolean {
        return false
    }

    /** Contenido Compose del plugin migrado (sin layout XML). */
    @Composable
    open fun ComposeContent() {
    }

    override fun onResume() {
        super.onResume()
    }

    override fun onPause() {
        super.onPause()
    }

    open fun onActionClick(context: Context?) {

    }

    public override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (getSharedPreferences("THEME", 0).getBoolean("isDark", true))
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        setTitle(System.getCurrentTarget().toString() + " > " + getString(mNameStringId))
        if (hasComposeContent()) {
            val dark = getSharedPreferences("THEME", 0)
                .getBoolean("isDark", true)
            setContent {
                CSploitTheme(dark = dark) {
                    ComposeContent()
                }
            }
        } else {
            setContentView(mLayoutId)
        }
        // Icono + nombre cSploit completos junto al titulo.
        BrandHeader.installActionBar(this, title)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.itemId) {
            android.R.id.home -> {

                onBackPressed()

                return true
            }

            else -> return super.onOptionsItemSelected(item)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        super.onBackPressed()
        overridePendingTransition(R.anim.slide_in_left, R.anim.slide_out_left)
    }

    open fun onRpcChange(currentValue: RPCClient?) {
    }

    companion object {
        const val NO_LAYOUT = -1
    }
}
