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
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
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
 * Navegación ESTRUCTURAL nueva: las pantallas principales ya
 * no usan barra inferior; usan un RIEL LATERAL izquierdo
 * (CSploitSideRail) con destinos en vertical y el botón de
 * escaneo anclado abajo del riel. Las pantallas secundarias
 * (Terminal, IA, plugins, ADB) conservan un muelle inferior
 * compacto asimétrico: baldosa cuadrada de escaneo a la
 * izquierda y destinos a la derecha, sin botón central.
 * Mismas acciones reales de siempre; el radar gira/pulsa
 * solo con escaneo real confirmado.
 */

private fun navigateTo(activity: Activity?, selected: Int, index: Int) {
    if (activity == null || index == selected) return
    val names = arrayOf("Dispositivos", "Red", "Herramientas", "Ajustes")
    AppLog.navigation("Navegación → " + names[index])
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
                    activity, R.string.select_target, Toast.LENGTH_SHORT
                ).show()
                val intent = Intent(activity, MainActivity::class.java)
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

private fun scanAction(
    activity: Activity?, onScanAction: (() -> Unit)?
) {
    AppLog.button("Navegación: escaneo")
    if (onScanAction != null) {
        onScanAction()
    } else if (activity != null) {
        val intent = Intent(activity, MainActivity::class.java)
        intent.addFlags(
            Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_SINGLE_TOP
        )
        intent.putExtra(MainActivity.EXTRA_START_NETWORK_SCAN, true)
        activity.startActivity(intent)
    }
}

@Composable
private fun rememberScanning(): Boolean {
    var scanning by remember { mutableStateOf(BottomNav.isScanningReal()) }
    LaunchedEffect(Unit) {
        while (true) {
            scanning = BottomNav.isScanningReal()
            delay(500L)
        }
    }
    return scanning
}

@Composable
private fun ScanButton(
    scanning: Boolean,
    sizeDp: Int,
    onClick: () -> Unit
) {
    val transition = rememberInfiniteTransition(label = "radar")
    val sweep by transition.animateFloat(
        initialValue = 0f, targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(1400, easing = LinearEasing)),
        label = "sweep"
    )
    val pulse by transition.animateFloat(
        initialValue = 1f, targetValue = 1.08f,
        animationSpec = infiniteRepeatable(
            tween(650, easing = LinearEasing), RepeatMode.Reverse
        ),
        label = "pulse"
    )
    Box(
        modifier = Modifier
            .size(sizeDp.dp)
            .scale(if (scanning) pulse else 1f)
            .shadow(14.dp, CircleShape, clip = false)
            .clip(CircleShape)
            .background(
                CSploitTokens.accentDiagonalBrush()
            )
            .border(
                2.dp, CSploitTokens.Phosphor.copy(alpha = 0.8f), CircleShape
            )
            .clickable(role = Role.Button) { onClick() },
        contentAlignment = Alignment.Center
    ) {
        Image(
            painter = painterResource(R.drawable.ic_radar_sweep),
            contentDescription = stringResource(
                if (scanning) R.string.ui_scanning else R.string.ui_scan
            ),
            modifier = Modifier
                .size((sizeDp * 0.55f).dp)
                .rotate(if (scanning) sweep else 0f),
            contentScale = ContentScale.Fit
        )
    }
}

@Composable
private fun NavItem(
    iconRes: Int, labelRes: Int, selected: Boolean,
    modifier: Modifier = Modifier, onClick: () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    val tint = if (selected) CSploitTokens.Phosphor
        else colors.onSurfaceVariant
    Column(
        modifier = modifier
            .height(58.dp)
            .clip(RoundedCornerShape(22.dp))
            .background(
                if (selected) Brush.verticalGradient(
                    listOf(
                        CSploitTokens.PrimaryContainer,
                        CSploitTokens.SurfaceContainerLow
                    )
                ) else Brush.verticalGradient(
                    listOf(
                        colors.surfaceContainer,
                        colors.surfaceContainer
                    )
                )
            )
            .border(
                1.dp,
                if (selected) CSploitTokens.Phosphor.copy(alpha = 0.65f)
                else colors.surfaceContainer,
                RoundedCornerShape(22.dp)
            )
            .clickable(role = Role.Button) { onClick() },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = stringResource(labelRes),
            modifier = Modifier.size(21.dp).scale(if (selected) 1.08f else 0.96f),
            contentScale = ContentScale.Fit,
            colorFilter = ColorFilter.tint(tint)
        )
        Spacer(Modifier.height(3.dp))
        Text(
            text = stringResource(labelRes), color = tint,
            fontSize = 11.sp, maxLines = 1,
            fontWeight = if (selected) FontWeight.Bold
                else FontWeight.Medium
        )
        Spacer(Modifier.height(3.dp))
        Box(
            modifier = Modifier
                .width(26.dp)
                .height(3.dp)
                .clip(RoundedCornerShape(2.dp))
                .background(
                    if (selected) CSploitTokens.accentBrush()
                    else Brush.horizontalGradient(
                        listOf(
                            colors.surfaceContainer,
                            colors.surfaceContainer
                        )
                    )
                )
        )
    }
}

/**
 * Muelle inferior opción 3: píldora flotante con borde
 * degradado magenta→naranja, destino activo magenta con
 * subrayado degradado y botón central de escaneo elevado
 * con degradado y brillo. Área segura inferior respetada.
 */
@Composable
fun CSploitBottomNav(
    selected: Int,
    modifier: Modifier = Modifier,
    onScanAction: (() -> Unit)? = null
) {
    val activity = LocalContext.current as? Activity
    val colors = MaterialTheme.colorScheme
    val scanning = rememberScanning()
    Box(
        modifier = modifier
            .fillMaxWidth()
            .windowInsetsPadding(WindowInsets.navigationBars)
            .padding(start = 14.dp, end = 14.dp, bottom = 12.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 22.dp)
                .shadow(
                    18.dp, RoundedCornerShape(32.dp), clip = false,
                    spotColor = CSploitTokens.Phosphor.copy(alpha = 0.6f)
                )
                .clip(RoundedCornerShape(32.dp))
                .background(
                    Brush.verticalGradient(
                        listOf(
                            colors.surfaceContainerHigh,
                            colors.surfaceContainerLow
                        )
                    )
                )
                .border(
                    1.5.dp, CSploitTokens.reliefBorderBrush(),
                    RoundedCornerShape(32.dp)
                )
                .padding(horizontal = 8.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            NavItem(
                R.drawable.ic_ui_home, R.string.ui_devices,
                selected == BottomNav.DEVICES,
                Modifier.weight(1f)
            ) { navigateTo(activity, selected, BottomNav.DEVICES) }
            NavItem(
                R.drawable.ic_ui_globe, R.string.ui_network,
                selected == BottomNav.NETWORK,
                Modifier.weight(1f)
            ) { navigateTo(activity, selected, BottomNav.NETWORK) }
            Spacer(Modifier.weight(1f))
            NavItem(
                R.drawable.ic_ui_tools, R.string.ui_tools,
                selected == BottomNav.TOOLS,
                Modifier.weight(1f)
            ) { navigateTo(activity, selected, BottomNav.TOOLS) }
            NavItem(
                R.drawable.ic_ui_settings, R.string.ui_settings_short,
                selected == BottomNav.SETTINGS,
                Modifier.weight(1f)
            ) { navigateTo(activity, selected, BottomNav.SETTINGS) }
        }
        Box(
            modifier = Modifier.align(Alignment.TopCenter)
        ) {
            ScanButton(scanning = scanning, sizeDp = 68) {
                scanAction(activity, onScanAction)
            }
        }
    }
}

/**
 * Andamio de navegación según diseño: opción 1 = riel
 * lateral flotante izquierdo (imagen baf10242); opciones
 * 2 y 3 = muelle inferior con escaneo central elevado.
 * El contenido recibe el Modifier con peso correcto en
 * cada acomodo (sin deformar en densidades/áreas seguras).
 */
@Composable
fun CSploitNavScaffold(
    selected: Int,
    onScanAction: (() -> Unit)? = null,
    content: @Composable (Modifier) -> Unit
) {
    if (CSploitDesign.sideRail) {
        Row(modifier = Modifier.fillMaxSize()) {
            CSploitSideRail(
                selected = selected, onScanAction = onScanAction
            )
            content(
                Modifier.weight(1f).fillMaxHeight()
            )
        }
    } else {
        Column(modifier = Modifier.fillMaxSize()) {
            content(
                Modifier.weight(1f).fillMaxWidth()
            )
            CSploitBottomNav(
                selected = selected, onScanAction = onScanAction
            )
        }
    }
}

@Composable
private fun RailItem(
    iconRes: Int, labelRes: Int, selected: Boolean, onClick: () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    val tint = if (selected) colors.onPrimary
        else colors.onSurfaceVariant
    Column(
        modifier = Modifier
            .width(72.dp)
            .height(72.dp)
            .shadow(
                if (selected) 12.dp else 4.dp,
                RoundedCornerShape(20.dp), clip = false,
                spotColor = CSploitTokens.Phosphor.copy(alpha = 0.6f)
            )
            .clip(RoundedCornerShape(20.dp))
            .background(
                if (selected) CSploitTokens.accentDiagonalBrush()
                else CSploitTokens.controlBrush()
            )
            .border(
                1.5.dp, CSploitTokens.reliefBorderBrush(),
                RoundedCornerShape(20.dp)
            )
            .clickable(role = Role.Button) { onClick() },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = stringResource(labelRes),
            modifier = Modifier.size(23.dp),
            contentScale = ContentScale.Fit,
            colorFilter = ColorFilter.tint(tint)
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = stringResource(labelRes), color = tint,
            fontSize = 11.sp, maxLines = 1,
            fontWeight = if (selected) FontWeight.Bold
                else FontWeight.Medium
        )
    }
}

/** Riel lateral flotante de la opción 1. */
@Composable
fun CSploitSideRail(
    selected: Int,
    modifier: Modifier = Modifier,
    onScanAction: (() -> Unit)? = null
) {
    val activity = LocalContext.current as? Activity
    val colors = MaterialTheme.colorScheme
    val scanning = rememberScanning()
    Column(
        modifier = modifier
            .windowInsetsPadding(WindowInsets.navigationBars)
            .padding(start = 10.dp, top = 14.dp, bottom = 14.dp)
            .width(88.dp)
            .fillMaxHeight()
            .shadow(
                18.dp, RoundedCornerShape(32.dp), clip = false,
                spotColor = CSploitTokens.Phosphor.copy(alpha = 0.55f)
            )
            .clip(RoundedCornerShape(32.dp))
            .background(
                Brush.verticalGradient(
                    listOf(
                        colors.surfaceContainerHigh,
                        colors.surfaceContainerLow
                    )
                )
            )
            .border(
                1.5.dp, CSploitTokens.reliefBorderBrush(),
                RoundedCornerShape(32.dp)
            )
            .padding(horizontal = 8.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        RailItem(
            R.drawable.ic_ui_home, R.string.ui_devices,
            selected == BottomNav.DEVICES
        ) { navigateTo(activity, selected, BottomNav.DEVICES) }
        RailItem(
            R.drawable.ic_ui_globe, R.string.ui_network,
            selected == BottomNav.NETWORK
        ) { navigateTo(activity, selected, BottomNav.NETWORK) }
        RailItem(
            R.drawable.ic_ui_tools, R.string.ui_tools,
            selected == BottomNav.TOOLS
        ) { navigateTo(activity, selected, BottomNav.TOOLS) }
        RailItem(
            R.drawable.ic_ui_settings, R.string.ui_settings_short,
            selected == BottomNav.SETTINGS
        ) { navigateTo(activity, selected, BottomNav.SETTINGS) }
        Spacer(Modifier.weight(1f))
        ScanButton(scanning = scanning, sizeDp = 64) {
            scanAction(activity, onScanAction)
        }
        Text(
            text = stringResource(
                if (scanning) R.string.ui_scanning else R.string.ui_scan
            ),
            color = if (scanning) CSploitTokens.Phosphor
                else colors.onSurfaceVariant,
            fontSize = 11.sp, fontWeight = FontWeight.Bold,
            maxLines = 1
        )
    }
}
