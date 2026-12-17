package org.csploit.android.ui.compose

import android.app.Activity
import android.content.Intent
import android.widget.Toast
import androidx.compose.animation.core.LinearEasing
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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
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
import org.csploit.android.services.LanSweepScanner
import org.csploit.android.services.Services

/**
 * Composables compartidos de las pantallas de ajustes/herramienta
 * migradas a Compose puro (diseno 03 y diseno 04 ya aprobados).
 * Mismos tamanos que dimens.xml: pantalla 16dp, tarjeta 18dp,
 * fila 64dp, icono 40dp, boton 48dp, letra 24/18/16/15/13/12/11sp.
 */

// Alias de los tokens v4 (CSploitTokens): sin colores propios.
// CfgDesignBg pasa del verde #020604 al fondo unico #05070F.
val CfgPhosphor = CSploitTokens.Phosphor
val CfgPhosphorDark = CSploitTokens.OnAccent
val CfgDesignBg = CSploitTokens.Background
val CfgDesignBorder = CSploitTokens.BorderGreen
val CfgDesignMuted = CSploitTokens.Muted
val CfgWarning = CSploitTokens.Amber

// ------------------------------------------------------------------
// Dialogos Compose (sustituyen los dialogos de vistas)
// ------------------------------------------------------------------

sealed interface CfgDialog {
    data class Message(
        val title: String,
        val message: String,
        val positiveLabel: String,
        val onPositive: (() -> Unit)? = null,
        val negativeLabel: String? = null,
        val onNegative: (() -> Unit)? = null
    ) : CfgDialog

    data class Items(
        val title: String,
        val items: List<String>,
        val onPick: (Int) -> Unit
    ) : CfgDialog

    data class SingleChoice(
        val title: String,
        val items: List<String>,
        val selected: Int,
        val cancelLabel: String,
        val onPick: (Int) -> Unit
    ) : CfgDialog

    data class Input(
        val title: String,
        val initial: String,
        val keyboardType: KeyboardType = KeyboardType.Text,
        val positiveLabel: String,
        val negativeLabel: String,
        val onSubmit: (String) -> Unit
    ) : CfgDialog
}

/** Estado de dialogo observable desde la actividad/controlador. */
class CfgDialogState {
    var current: CfgDialog? by mutableStateOf(null)
        private set

    fun show(dialog: CfgDialog) {
        current = dialog
    }

    fun dismiss() {
        current = null
    }
}

@Composable
fun CfgDialogHost(state: CfgDialogState) {
    val dialog = state.current ?: return
    when (dialog) {
        is CfgDialog.Message -> AlertDialog(
            onDismissRequest = { state.dismiss() },
            title = { Text(dialog.title) },
            text = {
                SelectionContainer {
                    Text(
                        dialog.message,
                        modifier = Modifier
                            .heightIn(max = 420.dp)
                            .verticalScroll(rememberScrollState())
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    state.dismiss()
                    dialog.onPositive?.invoke()
                }) { Text(dialog.positiveLabel) }
            },
            dismissButton = {
                val label = dialog.negativeLabel
                if (label != null) {
                    TextButton(onClick = {
                        state.dismiss()
                        dialog.onNegative?.invoke()
                    }) { Text(label) }
                }
            }
        )

        is CfgDialog.Items -> AlertDialog(
            onDismissRequest = { state.dismiss() },
            title = { Text(dialog.title) },
            text = {
                Column(
                    modifier = Modifier
                        .heightIn(max = 420.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    dialog.items.forEachIndexed { index, item ->
                        Text(
                            item,
                            fontSize = 15.sp,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    state.dismiss()
                                    dialog.onPick(index)
                                }
                                .padding(vertical = 12.dp, horizontal = 4.dp)
                        )
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { state.dismiss() }) {
                    Text(stringResource(android.R.string.cancel))
                }
            }
        )

        is CfgDialog.SingleChoice -> AlertDialog(
            onDismissRequest = { state.dismiss() },
            title = { Text(dialog.title) },
            text = {
                Column(
                    modifier = Modifier
                        .heightIn(max = 420.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    dialog.items.forEachIndexed { index, item ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    state.dismiss()
                                    dialog.onPick(index)
                                }
                                .padding(vertical = 6.dp)
                        ) {
                            RadioButton(
                                selected = index == dialog.selected,
                                onClick = {
                                    state.dismiss()
                                    dialog.onPick(index)
                                }
                            )
                            Text(item, fontSize = 15.sp)
                        }
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { state.dismiss() }) {
                    Text(dialog.cancelLabel)
                }
            }
        )

        is CfgDialog.Input -> {
            var value by remember(dialog) { mutableStateOf(dialog.initial) }
            AlertDialog(
                onDismissRequest = { state.dismiss() },
                title = { Text(dialog.title) },
                text = {
                    OutlinedTextField(
                        value = value,
                        onValueChange = { value = it },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = dialog.keyboardType
                        ),
                        modifier = Modifier.fillMaxWidth()
                    )
                },
                confirmButton = {
                    TextButton(onClick = {
                        state.dismiss()
                        dialog.onSubmit(value)
                    }) { Text(dialog.positiveLabel) }
                },
                dismissButton = {
                    TextButton(onClick = { state.dismiss() }) {
                        Text(dialog.negativeLabel)
                    }
                }
            )
        }
    }
}

// ------------------------------------------------------------------
// Piezas diseno 03 (ajustes / actualizaciones)
// ------------------------------------------------------------------

@Composable
fun CfgCard(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .csploitRelief()
    ) { content() }
}

enum class CfgChipKind { Neutral, Online, Amber }

@Composable
fun CfgChip(
    text: String,
    kind: CfgChipKind = CfgChipKind.Neutral,
    modifier: Modifier = Modifier
) {
    val bg: Brush
    val fg: Color
    val borderBrush: Brush
    when (kind) {
        CfgChipKind.Online -> {
            bg = Brush.horizontalGradient(listOf(
                CSploitTokens.PrimaryContainer,
                CSploitTokens.SecondaryContainer))
            fg = CfgPhosphor
            borderBrush = CSploitTokens.accentBrush(alpha = 0.55f)
        }
        CfgChipKind.Amber -> {
            bg = Brush.horizontalGradient(listOf(
                CSploitTokens.AmberContainer,
                CSploitTokens.MagentaContainer))
            fg = CfgWarning
            borderBrush = Brush.horizontalGradient(listOf(
                CSploitTokens.Amber, CSploitTokens.Magenta))
        }
        CfgChipKind.Neutral -> {
            bg = CSploitTokens.controlBrush()
            fg = MaterialTheme.colorScheme.onSurfaceVariant
            borderBrush = CSploitTokens.accentBrush(alpha = 0.45f)
        }
    }
    Text(
        text,
        color = fg,
        fontSize = 12.sp,
        fontWeight = FontWeight.Bold,
        modifier = modifier.csploitRelief(
            shape = RoundedCornerShape(CSploitTokens.RadiusChip),
            brush = bg,
            elevation = 4.dp,
            borderBrush = borderBrush
        ).padding(horizontal = 10.dp, vertical = 3.dp)
    )
}

@Composable
fun CfgPrimaryButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier
            .height(48.dp)
            .alpha(if (enabled) 1f else 0.5f)
            .csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusControl),
                brush = CSploitTokens.accentBrush(),
                elevation = 8.dp
            )
            .clickable(enabled = enabled) { onClick() }
            .padding(horizontal = 14.dp)
    ) {
        Text(
            text,
            color = CfgPhosphorDark,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
fun CfgOutlineButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    textColor: Color = MaterialTheme.colorScheme.onSurface,
    onClick: () -> Unit
) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier
            .height(48.dp)
            .alpha(if (enabled) 1f else 0.5f)
            .csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusControl),
                brush = CSploitTokens.controlBrush(),
                elevation = 6.dp,
                borderBrush = Brush.horizontalGradient(listOf(
                    CSploitTokens.Cyan, CSploitTokens.Violet))
            )
            .clickable(enabled = enabled) { onClick() }
            .padding(horizontal = 14.dp)
    ) {
        Text(
            text,
            color = textColor,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
fun CfgDivider() {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(1.dp)
            .padding(start = 72.dp, end = 14.dp)
            .background(CSploitTokens.accentBrush(alpha = 0.35f))
    )
}

@Composable
fun CfgSwitch(checked: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    Switch(
        checked = checked,
        onCheckedChange = onChange,
        enabled = enabled,
        colors = SwitchDefaults.colors(
            checkedThumbColor = CfgPhosphorDark,
            checkedTrackColor = CfgPhosphor,
            uncheckedThumbColor = Color.White,
            uncheckedTrackColor = CSploitTokens.SurfaceVariant,
            uncheckedBorderColor = Color.Transparent
        )
    )
}

/** Fila icono + titulo + descripcion + interruptor (diseno 03). */
@Composable
fun CfgSwitchRow(
    iconRes: Int,
    title: String,
    description: String,
    checked: Boolean,
    enabled: Boolean = true,
    stateLabel: String? = null,
    onChange: (Boolean) -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .alpha(if (enabled) 1f else 0.45f)
            .clickable(enabled = enabled) { onChange(!checked) }
            .padding(horizontal = 14.dp, vertical = 12.dp)
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = null,
            modifier = Modifier.size(40.dp).padding(2.dp),
            contentScale = ContentScale.Fit
        )
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(start = 14.dp)
        ) {
            Text(
                title,
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 16.sp
            )
            if (description.isNotEmpty()) {
                Text(
                    description,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(top = 2.dp)
                )
            }
            if (stateLabel != null) {
                Text(
                    stateLabel,
                    color = if (checked) CfgPhosphor
                    else MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(top = 2.dp)
                )
            }
        }
        CfgSwitch(checked = checked, enabled = enabled, onChange = onChange)
    }
}

/** Fila icono + titulo + valor + chevron (diseno 03). */
@Composable
fun CfgNavRow(
    iconRes: Int,
    title: String,
    value: String,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .alpha(if (enabled) 1f else 0.45f)
            .clickable(enabled = enabled) { onClick() }
            .padding(horizontal = 14.dp, vertical = 12.dp)
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = null,
            modifier = Modifier.size(40.dp).padding(2.dp),
            contentScale = ContentScale.Fit
        )
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(start = 14.dp)
        ) {
            Text(
                title,
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 16.sp
            )
            if (value.isNotEmpty()) {
                Text(
                    value,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(top = 2.dp)
                )
            }
        }
        Image(
            painter = painterResource(R.drawable.ic_ui_chevron),
            contentDescription = null,
            modifier = Modifier.size(24.dp).padding(start = 8.dp),
            contentScale = ContentScale.Fit
        )
    }
}

// ------------------------------------------------------------------
// Barra inferior (misma navegacion/acciones que gui/BottomNav)
// ------------------------------------------------------------------

/**
 * Barra inferior Compose: Dispositivos / Red / escaneo central /
 * Herramientas / Ajustes, con las mismas acciones reales que
 * [BottomNav.setup] y el barrido girando solo mientras el escaneo
 * real esta confirmado en curso.
 */
@Composable
fun CfgBottomNav(activity: Activity, selected: Int) {
    var scanning by remember { mutableStateOf(BottomNav.isScanningReal()) }
    LaunchedEffect(Unit) {
        while (true) {
            scanning = BottomNav.isScanningReal()
            delay(500L)
        }
    }
    val transition = rememberInfiniteTransition(label = "scan")
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(1600, easing = LinearEasing)
        ),
        label = "scanAngle"
    )

    fun open(index: Int) {
        if (index == selected) return
        val names = arrayOf("Dispositivos", "Red", "Herramientas", "Ajustes")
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

    Box(modifier = Modifier.fillMaxWidth()) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 22.dp)
                .csploitRelief(
                    shape = RoundedCornerShape(
                        topStart = CSploitTokens.RadiusNavTop,
                        topEnd = CSploitTokens.RadiusNavTop
                    ),
                    brush = Brush.horizontalGradient(listOf(
                        CSploitTokens.CardGreenTop,
                        MaterialTheme.colorScheme.surface,
                        MaterialTheme.colorScheme.tertiaryContainer)),
                    elevation = 12.dp
                )
                .padding(start = 8.dp, top = 8.dp, end = 8.dp, bottom = 10.dp)
        ) {
            val items = listOf(
                Triple(BottomNav.DEVICES, R.drawable.ic_ui_home, R.string.ui_devices),
                Triple(BottomNav.NETWORK, R.drawable.ic_ui_globe, R.string.ui_network)
            )
            val itemsRight = listOf(
                Triple(BottomNav.TOOLS, R.drawable.ic_ui_tools, R.string.ui_tools),
                Triple(
                    BottomNav.SETTINGS, R.drawable.ic_ui_settings,
                    R.string.ui_settings_short
                )
            )
            for ((index, icon, label) in items) {
                CfgNavItem(
                    icon, label, index == selected,
                    Modifier.weight(1f)
                ) { open(index) }
            }
            Spacer(modifier = Modifier.weight(1f))
            for ((index, icon, label) in itemsRight) {
                CfgNavItem(
                    icon, label, index == selected,
                    Modifier.weight(1f)
                ) { open(index) }
            }
        }
        // Boton central circular elevado: escanea de verdad en
        // Dispositivos; gira solo con escaneo real confirmado.
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .align(Alignment.TopCenter)
                .size(64.dp)
                .shadow(12.dp, CircleShape, clip = false,
                    spotColor = CfgPhosphor)
                .clip(CircleShape)
                .background(CSploitTokens.accentDiagonalBrush())
                .background(
                    CSploitTokens.highlightBrush(), CircleShape)
                .border(4.dp, MaterialTheme.colorScheme.background, CircleShape)
                .clickable {
                    AppLog.button("Barra inferior: escaneo central")
                    val intent = Intent(activity, MainActivity::class.java)
                    intent.addFlags(
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                            Intent.FLAG_ACTIVITY_SINGLE_TOP
                    )
                    intent.putExtra(
                        MainActivity.EXTRA_START_NETWORK_SCAN, true
                    )
                    activity.startActivity(intent)
                    scanning = try {
                        Services.getNetworkRadar()
                            .isUserScanConfirmed() ||
                            LanSweepScanner.isRunning()
                    } catch (t: Throwable) {
                        LanSweepScanner.isRunning()
                    }
                }
        ) {
            Image(
                painter = painterResource(R.drawable.ic_radar_sweep),
                contentDescription = stringResource(R.string.ui_scan),
                modifier = Modifier
                    .size(38.dp)
                    .rotate(if (scanning) angle else 0f),
                contentScale = ContentScale.Fit
            )
        }
    }
}

@Composable
private fun CfgNavItem(
    iconRes: Int,
    labelRes: Int,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
        modifier = modifier
            .height(56.dp)
            .then(
                if (selected) Modifier.csploitRelief(
                    shape = RoundedCornerShape(
                        CSploitTokens.RadiusControl),
                    brush = CSploitTokens.accentBrush(),
                    elevation = 7.dp
                ) else Modifier.clip(
                    RoundedCornerShape(CSploitTokens.RadiusControl))
            )
            .clickable { onClick() }
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = stringResource(labelRes),
            modifier = Modifier.size(24.dp),
            contentScale = ContentScale.Fit
        )
        Text(
            stringResource(labelRes),
            color = if (selected) CfgPhosphorDark
            else MaterialTheme.colorScheme.onSurfaceVariant,
            fontSize = 11.sp,
            modifier = Modifier.padding(top = 2.dp)
        )
    }
}

// ------------------------------------------------------------------
// Piezas diseno 04 (negro / verde fosforescente: ToolDetail, ADB)
// ------------------------------------------------------------------

@Composable
fun CfgDesignCard(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .csploitRelief(brush = CSploitTokens.cardTintedBrush())
            .padding(14.dp)
    ) { content() }
}

@Composable
fun CfgDesignChip(
    text: String,
    highlighted: Boolean = false,
    modifier: Modifier = Modifier
) {
    Text(
        text,
        color = if (highlighted) CfgPhosphor else CfgDesignMuted,
        fontSize = 12.sp,
        fontWeight = FontWeight.Bold,
        modifier = modifier.csploitRelief(
            shape = RoundedCornerShape(CSploitTokens.RadiusChip),
            brush = Brush.horizontalGradient(listOf(
                CSploitTokens.ChipBg, CSploitTokens.CardVioletBottom)),
            elevation = 4.dp,
            borderBrush = CSploitTokens.accentBrush(alpha = 0.55f)
        ).padding(horizontal = 10.dp, vertical = 3.dp)
    )
}

@Composable
fun CfgDesignIcon(iconRes: Int, size: Int = 48) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .size(size.dp)
            .csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusControl),
                brush = Brush.linearGradient(listOf(
                    CSploitTokens.IconBg,
                    CSploitTokens.SecondaryContainer)),
                elevation = 6.dp
            )
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = null,
            modifier = Modifier.size((size - 18).dp),
            contentScale = ContentScale.Fit
        )
    }
}

/** Fila tarjeta diseno 04: icono, titulo, detalle y chip. */
@Composable
fun CfgInfoRow(
    iconRes: Int,
    title: String,
    detail: String,
    chip: String,
    highlighted: Boolean
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 8.dp)
            .csploitRelief(
                brush = if (highlighted)
                    CSploitTokens.cardContainerBrush()
                else CSploitTokens.cardBrush(),
                elevation = 6.dp,
                borderBrush = CSploitTokens.accentBrush(
                    alpha = if (highlighted) 1f else 0.45f)
            )
            .padding(13.dp)
    ) {
        CfgDesignIcon(iconRes)
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(start = 12.dp)
        ) {
            Text(
                title, color = Color.White, fontSize = 15.sp,
                fontWeight = FontWeight.Bold
            )
            Text(detail, color = CfgDesignMuted, fontSize = 13.sp)
        }
        CfgDesignChip(chip, highlighted)
    }
}

@Composable
fun CfgPhosphorButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier
            .heightIn(min = 48.dp)
            .alpha(if (enabled) 1f else 0.5f)
            .csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusControl),
                brush = CSploitTokens.accentBrush(),
                elevation = 8.dp
            )
            .clickable(enabled = enabled) { onClick() }
            .padding(horizontal = 14.dp, vertical = 10.dp)
    ) {
        Text(
            text,
            color = CfgPhosphorDark,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
fun CfgDesignOutlineButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier
            .heightIn(min = 48.dp)
            .alpha(if (enabled) 1f else 0.5f)
            .csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusControl),
                brush = Brush.horizontalGradient(listOf(
                    CSploitTokens.ChipBg,
                    CSploitTokens.CardVioletBottom)),
                elevation = 5.dp,
                borderBrush = Brush.horizontalGradient(listOf(
                    CSploitTokens.Cyan, CSploitTokens.Violet))
            )
            .clickable(enabled = enabled) { onClick() }
            .padding(horizontal = 12.dp, vertical = 10.dp)
    ) {
        Text(
            text,
            color = Color.White,
            fontSize = 13.sp,
            textAlign = TextAlign.Center
        )
    }
}

/** Campo de texto diseno 04 (consola). */
@Composable
fun CfgDesignField(
    value: String,
    onValueChange: (String) -> Unit,
    hint: String,
    modifier: Modifier = Modifier,
    keyboardType: KeyboardType = KeyboardType.Text
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        placeholder = { Text(hint, color = CfgDesignMuted) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        textStyle = androidx.compose.ui.text.TextStyle(
            color = Color.White, fontSize = 15.sp
        ),
        colors = androidx.compose.material3.OutlinedTextFieldDefaults.colors(
            focusedBorderColor = CfgPhosphor,
            unfocusedBorderColor = CSploitTokens.BorderDim,
            focusedContainerColor = CfgDesignBg,
            unfocusedContainerColor = CfgDesignBg,
            cursorColor = CfgPhosphor
        ),
        shape = RoundedCornerShape(CSploitTokens.RadiusControl),
        modifier = modifier
    )
}

/** Registro en vivo (consola monoespaciada, como submenu_live_log). */
@Composable
fun CfgLiveLog(lines: List<String>, modifier: Modifier = Modifier) {
    val scroll = rememberScrollState()
    LaunchedEffect(lines.size) {
        scroll.animateScrollTo(scroll.maxValue)
    }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusControl),
                brush = Brush.linearGradient(listOf(
                    CSploitTokens.ConsoleBg,
                    CSploitTokens.CardBlueMid)),
                elevation = 6.dp,
                borderBrush = Brush.horizontalGradient(listOf(
                    CSploitTokens.Cyan, CSploitTokens.Violet))
            )
            .padding(horizontal = 12.dp, vertical = 8.dp)
    ) {
        Text(
            "REGISTRO EN VIVO",
            color = CSploitTokens.PhosphorSecondary,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.3.sp
        )
        SelectionContainer {
            Text(
                lines.joinToString("\n"),
                color = CfgPhosphor,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(72.dp)
                    .padding(top = 4.dp)
                    .verticalScroll(scroll)
            )
        }
    }
}

/** Cabecera con marca aprobada y volver (sustituye ActionBar). */
@Composable
fun CfgBrandTopBar(
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    trailing: @Composable () -> Unit = {}
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 8.dp, vertical = 6.dp)
    ) {
        Text(
            "←",
            color = MaterialTheme.colorScheme.onSurface,
            fontSize = 22.sp,
            modifier = Modifier
                .clip(CircleShape)
                .clickable { onBack() }
                .padding(horizontal = 10.dp, vertical = 6.dp)
        )
        CSploitBrandHeader(
            modifier = Modifier.width(108.dp).height(30.dp)
        )
        Spacer(modifier = Modifier.weight(1f))
        trailing()
    }
}

/** Pantalla completa con scroll y barra inferior opcional. */
@Composable
fun CfgScreen(
    bottomBar: @Composable (() -> Unit)? = null,
    content: @Composable () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(16.dp)
        ) { content() }
        bottomBar?.invoke()
    }
}
