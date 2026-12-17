package org.csploit.android.ui.compose

import android.app.Activity
import android.content.Intent
import android.widget.Toast
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.scale
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import org.csploit.android.ActionActivity
import org.csploit.android.MainActivity
import org.csploit.android.R
import org.csploit.android.SettingsUiActivity
import org.csploit.android.WifiScannerActivity
import org.csploit.android.core.AppLog
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav

/**
 * Navegación inferior flotante del rediseño: píldora tonal
 * despegada de los bordes (márgenes laterales e inferior),
 * destino seleccionado con indicador de contenedor primario
 * y botón central de escaneo sólido elevado sobre la
 * píldora, cuyo barrido gira y pulsa solo con el escaneo
 * real confirmado (BottomNav.isScanningReal, vigilado cada
 * 500 ms). Es la única barra de la app: la usan pantallas
 * principales, plugins, ajustes, Terminal e IA con las
 * mismas acciones reales de siempre.
 *
 * @param selected BottomNav.DEVICES / NETWORK / TOOLS / SETTINGS.
 * @param onScanAction acción de escaneo de la pantalla actual; si
 *        es null, el botón central lleva a Dispositivos y arranca
 *        el escaneo de red automáticamente allí.
 */
@Composable
fun CSploitBottomNav(
    selected: Int,
    modifier: Modifier = Modifier,
    onScanAction: (() -> Unit)? = null
) {
    val activity = LocalContext.current as? Activity
    val colors = MaterialTheme.colorScheme

    var scanning by remember { mutableStateOf(BottomNav.isScanningReal()) }
    LaunchedEffect(Unit) {
        while (true) {
            scanning = BottomNav.isScanningReal()
            delay(500L)
        }
    }
    val transition = rememberInfiniteTransition(label = "radar")
    val sweepRotation by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            tween(1400, easing = LinearEasing)
        ),
        label = "sweep"
    )
    val pulse by transition.animateFloat(
        initialValue = 1f,
        targetValue = 1.07f,
        animationSpec = infiniteRepeatable(
            tween(650, easing = LinearEasing),
            RepeatMode.Reverse
        ),
        label = "pulse"
    )

    fun navigate(index: Int) {
        if (activity == null || index == selected) return
        val names = arrayOf(
            "Dispositivos", "Red", "Herramientas", "Ajustes"
        )
        AppLog.navigation("Barra inferior → " + names[index])
        when (index) {
            BottomNav.DEVICES -> {
                val intent = Intent(activity, MainActivity::class.java)
                intent.addFlags(
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP
                )
                activity.startActivity(intent)
            }
            BottomNav.NETWORK -> activity.startActivity(
                Intent(activity, WifiScannerActivity::class.java)
            )
            BottomNav.TOOLS ->
                if (System.getCurrentTarget() != null) {
                    activity.startActivity(
                        Intent(activity, ActionActivity::class.java)
                    )
                } else {
                    Toast.makeText(
                        activity, R.string.select_target,
                        Toast.LENGTH_SHORT
                    ).show()
                    val intent =
                        Intent(activity, MainActivity::class.java)
                    intent.addFlags(
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                            Intent.FLAG_ACTIVITY_SINGLE_TOP
                    )
                    activity.startActivity(intent)
                }
            BottomNav.SETTINGS -> activity.startActivity(
                Intent(activity, SettingsUiActivity::class.java)
            )
        }
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 16.dp, bottom = 14.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 18.dp)
                .shadow(
                    10.dp,
                    RoundedCornerShape(CSploitTokens.RadiusNavTop),
                    clip = false
                )
                .clip(RoundedCornerShape(CSploitTokens.RadiusNavTop))
                .background(colors.surfaceContainerHigh)
                .border(
                    1.dp, colors.outlineVariant,
                    RoundedCornerShape(CSploitTokens.RadiusNavTop)
                )
                .padding(horizontal = 8.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            NavItem(
                iconRes = R.drawable.ic_ui_home,
                labelRes = R.string.ui_devices,
                selected = selected == BottomNav.DEVICES,
                modifier = Modifier.weight(1f)
            ) { navigate(BottomNav.DEVICES) }
            NavItem(
                iconRes = R.drawable.ic_ui_globe,
                labelRes = R.string.ui_network,
                selected = selected == BottomNav.NETWORK,
                modifier = Modifier.weight(1f)
            ) { navigate(BottomNav.NETWORK) }
            Spacer(Modifier.weight(1f))
            NavItem(
                iconRes = R.drawable.ic_ui_tools,
                labelRes = R.string.ui_tools,
                selected = selected == BottomNav.TOOLS,
                modifier = Modifier.weight(1f)
            ) { navigate(BottomNav.TOOLS) }
            NavItem(
                iconRes = R.drawable.ic_ui_settings,
                labelRes = R.string.ui_settings_short,
                selected = selected == BottomNav.SETTINGS,
                modifier = Modifier.weight(1f)
            ) { navigate(BottomNav.SETTINGS) }
        }
        // Botón central elevado: escaneo real, gira/pulsa solo
        // escaneando de verdad.
        Box(
            modifier = Modifier
                .align(Alignment.TopCenter)
                .size(60.dp)
                .scale(if (scanning) pulse else 1f)
                .shadow(10.dp, CircleShape, clip = false)
                .clip(CircleShape)
                .background(colors.primary)
                .border(5.dp, colors.background, CircleShape)
                .clickable(role = Role.Button) {
                    AppLog.button("Barra inferior: escaneo central")
                    if (onScanAction != null) {
                        onScanAction()
                    } else if (activity != null) {
                        val intent =
                            Intent(activity, MainActivity::class.java)
                        intent.addFlags(
                            Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                Intent.FLAG_ACTIVITY_SINGLE_TOP
                        )
                        intent.putExtra(
                            MainActivity.EXTRA_START_NETWORK_SCAN, true
                        )
                        activity.startActivity(intent)
                    }
                    scanning = BottomNav.isScanningReal()
                },
            contentAlignment = Alignment.Center
        ) {
            Image(
                painter = painterResource(R.drawable.ic_radar_sweep),
                contentDescription = stringResource(
                    if (scanning) R.string.ui_scanning
                    else R.string.ui_scan
                ),
                modifier = Modifier
                    .size(32.dp)
                    .rotate(if (scanning) sweepRotation else 0f),
                contentScale = ContentScale.Fit
            )
        }
    }
}

@Composable
private fun NavItem(
    iconRes: Int,
    labelRes: Int,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    val tint = if (selected) colors.onPrimaryContainer
        else colors.onSurfaceVariant
    Column(
        modifier = modifier
            .height(54.dp)
            .clip(RoundedCornerShape(20.dp))
            .background(
                if (selected) colors.primaryContainer
                else colors.surfaceContainerHigh
            )
            .clickable(role = Role.Button) { onClick() },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = stringResource(labelRes),
            modifier = Modifier.size(22.dp),
            contentScale = ContentScale.Fit,
            colorFilter = ColorFilter.tint(tint)
        )
        Spacer(Modifier.height(3.dp))
        Text(
            text = stringResource(labelRes),
            color = tint,
            fontSize = 11.sp,
            maxLines = 1,
            fontWeight = if (selected) FontWeight.Bold
                else FontWeight.Medium
        )
    }
}
