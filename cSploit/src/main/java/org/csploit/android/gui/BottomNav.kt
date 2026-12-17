package org.csploit.android.gui

import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.app.Activity
import android.graphics.drawable.Animatable
import android.content.Intent
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.TextView
import android.widget.Toast

import androidx.core.content.ContextCompat

import org.csploit.android.ActionActivity
import org.csploit.android.MainActivity
import org.csploit.android.R
import org.csploit.android.SettingsUiActivity
import org.csploit.android.WifiScannerActivity
import org.csploit.android.core.AppLog
import org.csploit.android.core.System
import org.csploit.android.services.LanSweepScanner
import org.csploit.android.services.Services

/**
 * Barra de navegación inferior del diseño (Dispositivos / Red /
 * escaneo central / Herramientas / Ajustes), cableada siempre a
 * pantallas y acciones reales de la app.
 */
class BottomNav private constructor() {

    companion object {
        const val DEVICES: Int = 0
        const val NETWORK: Int = 1
        const val TOOLS: Int = 2
        const val SETTINGS: Int = 3

        /**
         * @param scanAction acción de escaneo de red de la pantalla
         *                   actual (solo Dispositivos, que ya muestra el
         *                   panel); si es null, el botón central lleva a
         *                   Dispositivos y arranca el escaneo de red
         *                   automáticamente allí.
         */
        @JvmStatic
        fun setup(
            activity: Activity, root: View,
            selected: Int, scanAction: Runnable?
        ) {
            val ids = intArrayOf(
                R.id.navDevices, R.id.navNetwork,
                R.id.navTools, R.id.navSettings
            )
            for (i in ids.indices) {
                val index = i
                val item = root.findViewById<View>(ids[i]) ?: continue
                if (index == selected) {
                    item.setBackgroundResource(
                        R.drawable.bg_nav_selected_ui
                    )
                    tint(item, R.color.md_primary_dark)
                }
                item.setOnClickListener {
                    if (index == selected)
                        return@setOnClickListener
                    val names = arrayOf(
                        "Dispositivos",
                        "Red", "Herramientas", "Ajustes"
                    )
                    AppLog.navigation(
                        "Barra inferior → " + names[index]
                    )
                    when (index) {
                        DEVICES -> {
                            val intent = Intent(
                                activity,
                                MainActivity::class.java
                            )
                            intent.addFlags(
                                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                        Intent.FLAG_ACTIVITY_SINGLE_TOP
                            )
                            activity.startActivity(intent)
                        }
                        NETWORK ->
                            activity.startActivity(
                                Intent(
                                    activity,
                                    WifiScannerActivity::class.java
                                )
                            )
                        TOOLS ->
                            if (System.getCurrentTarget() != null) {
                                activity.startActivity(
                                    Intent(
                                        activity,
                                        ActionActivity::class.java
                                    )
                                )
                            } else {
                                Toast.makeText(
                                    activity,
                                    R.string.select_target,
                                    Toast.LENGTH_SHORT
                                ).show()
                                val intent = Intent(
                                    activity,
                                    MainActivity::class.java
                                )
                                intent.addFlags(
                                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                            Intent.FLAG_ACTIVITY_SINGLE_TOP
                                )
                                activity.startActivity(intent)
                            }
                        SETTINGS ->
                            activity.startActivity(
                                Intent(
                                    activity,
                                    SettingsUiActivity::class.java
                                )
                            )
                    }
                }
            }
            val center = root.findViewById<View>(R.id.navScanCenter)
            if (center != null) {
                center.setOnClickListener {
                    AppLog.button("Barra inferior: escaneo central")
                    if (scanAction != null) {
                        scanAction.run()
                    } else {
                        val intent = Intent(
                            activity, MainActivity::class.java
                        )
                        intent.addFlags(
                            Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                    Intent.FLAG_ACTIVITY_SINGLE_TOP
                        )
                        intent.putExtra(
                            MainActivity.EXTRA_START_NETWORK_SCAN,
                            true
                        )
                        activity.startActivity(intent)
                    }
                    // Sin fingir: la animación solo arranca si el
                    // escaneo real ya está confirmado en curso
                    // (barrido LAN o radar); si aún está
                    // «iniciando», el vigilante de abajo la
                    // arranca al confirmarse y la para al
                    // terminar o cancelarse.
                    syncCenterAnimation(center)
                }
                // Estado real al entrar en cualquier pantalla y
                // vigilante mientras la barra se ve: barrido girando
                // + pulso solo escaneando; parado al terminar,
                // cancelar o fallar, también si acaba en otra
                // pantalla.
                syncCenterAnimation(center)
                center.postDelayed(object : Runnable {
                    override fun run() {
                        if (!center.isAttachedToWindow)
                            return
                        syncCenterAnimation(center)
                        center.postDelayed(this, 500L)
                    }
                }, 500L)
            }
        }

        /** Escaneo real confirmado: radar del core o barrido LAN. */
        @JvmStatic
        fun isScanningReal(): Boolean {
            return try {
                Services.getNetworkRadar()
                    .isUserScanConfirmed() ||
                        LanSweepScanner.isRunning()
            } catch (t: Throwable) {
                LanSweepScanner.isRunning()
            }
        }

        /** Sincroniza la animación con el estado real. */
        @JvmStatic
        fun syncCenterAnimation(center: View) {
            setCenterAnimation(center, isScanningReal())
        }

        /** Gira el barrido y pulsa el botón solo escaneando. */
        @JvmStatic
        fun setCenterAnimation(
            center: View,
            scanning: Boolean
        ) {
            if (center !is ImageView)
                return
            val drawable = center.drawable
            if (drawable is Animatable) {
                if (scanning && !drawable.isRunning)
                    drawable.start()
                else if (!scanning && drawable.isRunning)
                    drawable.stop()
            }
            val tag = center.tag
            var pulse = if (tag is ObjectAnimator) tag else null
            if (scanning && pulse == null) {
                pulse = ObjectAnimator.ofFloat(
                    center, "scaleX",
                    1f, 1.07f
                )
                // scaleY acompaña con el mismo ritmo mediante
                // actualización del mismo animador.
                val target: View = center
                pulse.addUpdateListener { _: ValueAnimator ->
                    target.scaleY = target.scaleX
                }
                pulse.duration = 650L
                pulse.repeatCount = ValueAnimator.INFINITE
                pulse.repeatMode = ValueAnimator.REVERSE
                center.tag = pulse
                pulse.start()
            } else if (!scanning && pulse != null) {
                pulse.cancel()
                center.tag = null
                center.scaleX = 1f
                center.scaleY = 1f
            }
            center.contentDescription = center.context
                .getString(
                    if (scanning)
                        R.string.ui_scanning
                    else
                        R.string.ui_scan
                )
        }

        private fun tint(item: View, colorRes: Int) {
            if (item !is ViewGroup)
                return
            val color = ContextCompat.getColor(item.context, colorRes)
            for (i in 0 until item.childCount) {
                val child = item.getChildAt(i)
                if (child is ImageView)
                    child.setColorFilter(color)
                else if (child is TextView)
                    child.setTextColor(color)
            }
        }
    }
}
