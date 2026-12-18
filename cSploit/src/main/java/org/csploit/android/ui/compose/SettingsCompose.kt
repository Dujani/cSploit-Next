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
import androidx.compose.ui.draw.scale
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
 * Composables compartidos de ajustes/herramienta en el
 * rediseño Material 3 oscuro sobrio: pantalla con margen
 * 20dp, tarjetas planas agrupadas de radio 24 con filas
 * separadas por divisores con sangría, icono de fila en
 * contenedor tonal, chips píldora, botones sólidos/tonales
 * de 52dp y la navegación flotante única de la app.
 */

// Alias de los tokens v4 (CSploitTokens): sin colores propios.
// CfgDesignBg pasa del verde #020604 al fondo unico #05070F.
val CfgPhosphor get() = CSploitTokens.Phosphor
val CfgPhosphorDark get() = CSploitTokens.OnAccent
val CfgDesignBg get() = CSploitTokens.Background
val CfgDesignBorder get() = CSploitTokens.BorderGreen
val CfgDesignMuted get() = CSploitTokens.Muted
val CfgWarning get() = CSploitTokens.Amber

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
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            shape = RoundedCornerShape(28.dp),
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
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            shape = RoundedCornerShape(28.dp),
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
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            shape = RoundedCornerShape(28.dp),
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
                containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = RoundedCornerShape(28.dp),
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
    // Grupo plano: las filas viven dentro de una sola
    // superficie tonal; CfgDivider las separa con sangría.
    Column(
        modifier = modifier
            .fillMaxWidth()
            .csploitRelief()
            .padding(vertical = 6.dp)
    ) { content() }
}

enum class CfgChipKind { Neutral, Online, Amber }

@Composable
fun CfgChip(
    text: String,
    kind: CfgChipKind = CfgChipKind.Neutral,
    modifier: Modifier = Modifier
) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(CSploitTokens.RadiusChip)
    val bg: Color
    val fg: Color
    val borderColor: Color
    when (kind) {
        CfgChipKind.Online -> {
            bg = colors.primaryContainer
            fg = colors.onPrimaryContainer
            borderColor = colors.primary
        }
        CfgChipKind.Amber -> {
            bg = CSploitTokens.AmberContainer
            fg = CfgWarning
            borderColor = CSploitTokens.Amber
        }
        CfgChipKind.Neutral -> {
            bg = colors.surfaceContainerHigh
            fg = colors.onSurfaceVariant
            borderColor = colors.outlineVariant
        }
    }
    Text(
        text,
        color = fg,
        fontSize = 12.sp,
        fontWeight = FontWeight.Bold,
        modifier = modifier
            .clip(shape)
            .background(bg)
            .border(1.dp, borderColor, shape)
            .padding(horizontal = 12.dp, vertical = 5.dp)
    )
}

@Composable
fun CfgPrimaryButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    CSploitPrimaryButton(
        text = text, onClick = onClick,
        modifier = modifier, enabled = enabled
    )
}

@Composable
fun CfgOutlineButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    textColor: Color = MaterialTheme.colorScheme.onSurface,
    onClick: () -> Unit
) {
    // textColor se conserva en la firma; el botón tonal del
    // rediseño usa siempre onSurface para mantener contraste.
    @Suppress("UNUSED_EXPRESSION") textColor
    CSploitOutlineButton(
        text = text, onClick = onClick,
        modifier = modifier, enabled = enabled
    )
}

@Composable
fun CfgDivider() {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(1.dp)
            .padding(start = 76.dp, end = 18.dp)
            .background(MaterialTheme.colorScheme.outlineVariant)
    )
}

@Composable
fun CfgSwitch(checked: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    Switch(
        checked = checked,
        onCheckedChange = onChange,
        enabled = enabled,
        colors = SwitchDefaults.colors(
            checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
            checkedTrackColor = MaterialTheme.colorScheme.primary,
            uncheckedThumbColor = MaterialTheme.colorScheme.onSurfaceVariant,
            uncheckedTrackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
            uncheckedBorderColor = MaterialTheme.colorScheme.outline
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
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Box(
            modifier = Modifier
                .size(44.dp)
                .shadow(8.dp, CircleShape, clip = false)
                .clip(CircleShape)
                .background(CSploitTokens.cardContainerBrush())
                .border(
                    1.5.dp, CSploitTokens.reliefBorderBrush(),
                    CircleShape
                ),
            contentAlignment = Alignment.Center
        ) {
            Image(
                painter = painterResource(iconRes),
                contentDescription = null,
                modifier = Modifier.size(22.dp),
                contentScale = ContentScale.Fit
            )
        }
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(start = 14.dp)
        ) {
            Text(
                title,
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 16.sp,
                fontWeight = FontWeight.Medium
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
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Box(
            modifier = Modifier
                .size(44.dp)
                .shadow(8.dp, CircleShape, clip = false)
                .clip(CircleShape)
                .background(CSploitTokens.cardContainerBrush())
                .border(
                    1.5.dp, CSploitTokens.reliefBorderBrush(),
                    CircleShape
                ),
            contentAlignment = Alignment.Center
        ) {
            Image(
                painter = painterResource(iconRes),
                contentDescription = null,
                modifier = Modifier.size(22.dp),
                contentScale = ContentScale.Fit
            )
        }
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(start = 14.dp)
        ) {
            Text(
                title,
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 16.sp,
                fontWeight = FontWeight.Medium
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
        Box(
            modifier = Modifier
                .padding(start = 8.dp)
                .size(34.dp)
                .shadow(6.dp, CircleShape, clip = false)
                .clip(CircleShape)
                .background(CSploitTokens.controlBrush())
                .border(
                    1.dp, CSploitTokens.reliefBorderBrush(),
                    CircleShape
                ),
            contentAlignment = Alignment.Center
        ) {
            Image(
                painter = painterResource(R.drawable.ic_ui_chevron),
                contentDescription = null,
                modifier = Modifier.size(18.dp),
                contentScale = ContentScale.Fit
            )
        }
    }
}

// ------------------------------------------------------------------
// Barra inferior (misma navegacion/acciones que gui/BottomNav)
// ------------------------------------------------------------------

/**
 * Barra inferior de ajustes: la navegación flotante única
 * del rediseño, con las mismas acciones reales de siempre.
 */
@Composable
fun CfgBottomNav(activity: Activity, selected: Int) {
    @Suppress("UNUSED_EXPRESSION") activity
    CSploitBottomNav(selected = selected)
}

// ------------------------------------------------------------------
// Piezas de herramienta (ToolDetail, ADB) del rediseño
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
            .padding(18.dp)
    ) { content() }
}

@Composable
fun CfgDesignChip(
    text: String,
    highlighted: Boolean = false,
    modifier: Modifier = Modifier
) {
    CfgChip(
        text = text,
        kind = if (highlighted) CfgChipKind.Online
            else CfgChipKind.Neutral,
        modifier = modifier
    )
}

@Composable
fun CfgDesignIcon(iconRes: Int, size: Int = 40) {
    val transition = rememberInfiniteTransition(label = "cfgIcon")
    val pulse by transition.animateFloat(
        initialValue = 1f, targetValue = 1.04f,
        animationSpec = infiniteRepeatable(
            tween(1500), RepeatMode.Reverse
        ), label = "cfgIconScale"
    )
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .size(size.dp)
            .scale(pulse)
            .clip(RoundedCornerShape(CSploitTokens.RadiusControl))
            .background(MaterialTheme.colorScheme.primaryContainer)
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = null,
            modifier = Modifier.size((size - 15).dp),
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
            .padding(top = 10.dp)
            .csploitRelief(
                brush = if (highlighted)
                    CSploitTokens.cardContainerBrush()
                else CSploitTokens.cardBrush()
            )
            .padding(16.dp)
    ) {
        CfgDesignIcon(iconRes)
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(start = 12.dp)
        ) {
            Text(
                title, color = MaterialTheme.colorScheme.onSurface, fontSize = 15.sp,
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
    CSploitPrimaryButton(
        text = text, onClick = onClick,
        modifier = modifier, enabled = enabled
    )
}

@Composable
fun CfgDesignOutlineButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    CSploitOutlineButton(
        text = text, onClick = onClick,
        modifier = modifier, enabled = enabled
    )
}

/** Campo de texto tonal del rediseño. */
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
            color = MaterialTheme.colorScheme.onSurface, fontSize = 15.sp
        ),
        colors = androidx.compose.material3.OutlinedTextFieldDefaults.colors(
            focusedBorderColor = MaterialTheme.colorScheme.primary,
            unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant,
            focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            cursorColor = MaterialTheme.colorScheme.primary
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
            .clip(RoundedCornerShape(CSploitTokens.RadiusControl))
            .background(CSploitTokens.ConsoleBg)
            .border(
                1.dp, MaterialTheme.colorScheme.outlineVariant,
                RoundedCornerShape(CSploitTokens.RadiusControl)
            )
            .padding(horizontal = 14.dp, vertical = 10.dp)
    ) {
        Text(
            "REGISTRO EN VIVO",
            color = MaterialTheme.colorScheme.primary,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.3.sp
        )
        SelectionContainer {
            Text(
                lines.joinToString("\n"),
                color = MaterialTheme.colorScheme.onSurface,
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

/**
 * Cabecera del rediseño: marca aprobada completa y sola en
 * su fila (nada junto a ella); volver y la acción trailing
 * van en la fila siguiente.
 */
@Composable
fun CfgBrandTopBar(
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    trailing: @Composable () -> Unit = {}
) {
    val colors = MaterialTheme.colorScheme
    Column(modifier = modifier.fillMaxWidth()) {
        CSploitBrandHeader()
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(44.dp)
                    .clip(CircleShape)
                    .background(colors.surfaceContainerHigh)
                    .border(1.dp, colors.outlineVariant, CircleShape)
                    .clickable { onBack() }
            ) {
                Text(
                    "←",
                    color = colors.onSurface,
                    fontSize = 20.sp
                )
            }
            Spacer(modifier = Modifier.weight(1f))
            trailing()
        }
    }
}

/** Pantalla completa con scroll y barra inferior opcional.
 * El margen lateral es el del diseño activo
 * (CSploitTokens.ScreenPadding, LayoutSpec en Ajustes). */
@Composable
fun CfgScreen(
    bottomBar: @Composable (() -> Unit)? = null,
    navSelected: Int? = null,
    content: @Composable () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
    ) {
        if (navSelected != null) {
            CSploitNavScaffold(selected = navSelected) { contentModifier ->
                Column(
                    modifier = contentModifier
                        .verticalScroll(rememberScrollState())
                        .padding(
                            start = CSploitTokens.ScreenPadding,
                            top = 16.dp,
                            end = CSploitTokens.ScreenPadding,
                            bottom = 20.dp
                        )
                ) { content() }
            }
        } else {
            Column(modifier = Modifier.fillMaxSize()) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .padding(
                            start = CSploitTokens.ScreenPadding,
                            top = 16.dp,
                            end = CSploitTokens.ScreenPadding,
                            bottom = 20.dp
                        )
                ) { content() }
                bottomBar?.invoke()
            }
        }
    }
}
