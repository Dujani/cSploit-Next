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
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import java.util.Arrays
import org.csploit.android.R
import org.csploit.android.net.Target
import org.csploit.android.net.metasploit.RPCClient
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.ui.compose.ComposeBrandTopBar
import org.csploit.android.ui.compose.ComposeMenuAction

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

    /**
     * Acciones del menú ⋮ de la cabecera de marca Compose
     * (sustituye al menú ActionBar XML/por código). Se invoca
     * en composición: leer estado Compose aquí refresca
     * checked/enabled/visible al cambiar.
     */
    @Composable
    open fun composeMenuActions(): List<ComposeMenuAction> {
        return emptyList()
    }

    /**
     * true si la pantalla ya trae su propio botón de volver en
     * su cabecera Compose: la cabecera de marca no lo duplica
     * (solo marca completa + menú, como la ActionBar antes).
     */
    open fun hasOwnComposeBack(): Boolean {
        return false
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
        // Sin ActionBar: la cabecera es Compose (marca
        // completa + volver + menú del plugin).
        supportActionBar?.hide()
        if (hasComposeContent()) {
            val dark = getSharedPreferences("THEME", 0)
                .getBoolean("isDark", true)
            setContent {
                CSploitTheme(dark = dark) {
                    Column(modifier = Modifier.fillMaxSize()) {
                        ComposeBrandTopBar(
                            onBack = if (hasOwnComposeBack())
                                null
                            else ({ onBackPressed() }),
                            actions = { composeMenuActions() }
                        )
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxSize()
                        ) {
                            ComposeContent()
                        }
                    }
                }
            }
        } else {
            setContentView(mLayoutId)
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
