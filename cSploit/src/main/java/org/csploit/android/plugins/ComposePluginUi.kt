package org.csploit.android.plugins

import android.app.Activity
import android.content.Intent
import android.view.View
import android.widget.Toast
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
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
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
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
import org.csploit.android.ui.compose.CSploitTokens
import org.csploit.android.ui.compose.csploitRelief
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * UI Compose pura compartida por los plugins migrados
 * (diseno 03/04: negro + verde fosforescente, tarjetas con
 * borde verde, chips, consola y barra inferior). Sustituye
 * los layouts XML, LiveLog/BottomNav enlazados por ids y las
 * vistas Canvas clasicas sin cambiar datos ni acciones: los
 * estados de abajo son estado Compose real (mutableStateOf)
 * que la logica del plugin actualiza y la pantalla lee.
 */
/**
 * Alias de los tokens v4 (CSploitTokens): sin colores propios.
 * El fondo pasa del verde #020604 al unico #05070F y el
 * degradado primario al verde -> cian -> violeta; por eso
 * PhosphorBright/PhosphorEnd aliasan los extremos del acento.
 */
object PluginColors {
    val Background = CSploitTokens.Background
    val CardTop = CSploitTokens.CardTop
    val CardMid = CSploitTokens.CardMid
    val ChipBg = CSploitTokens.ChipBg
    val IconBg = CSploitTokens.IconBg
    val ConsoleBg = CSploitTokens.ConsoleBg
    val Border = CSploitTokens.BorderGreen
    val BorderDim = CSploitTokens.BorderDim
    val Phosphor = CSploitTokens.Phosphor
    val PhosphorBright = CSploitTokens.Phosphor
    val PhosphorEnd = CSploitTokens.Cyan
    val Cyan = CSploitTokens.Cyan
    val Violet = CSploitTokens.Violet
    val Magenta = CSploitTokens.Magenta
    val OnPhosphor = CSploitTokens.OnAccent
    val Muted = CSploitTokens.Muted
    val Hint = CSploitTokens.Hint
    val Amber = CSploitTokens.Amber
    val Red = CSploitTokens.Red
    val Orange = CSploitTokens.Orange
}

/** Texto observable: lo escribe la logica, lo lee Compose. */
open class ComposeTextState(initial: String = "") {
    private val textState = mutableStateOf(initial)
    var text: String
        get() = textState.value
        set(value) {
            textState.value = value
            textRes = null
        }
    var textRes: Int? by mutableStateOf(null)
    var visibility: Int by mutableIntStateOf(View.VISIBLE)
    var isEnabled: Boolean by mutableStateOf(true)
    var textColorInt: Int? by mutableStateOf(null)
    var backgroundRes: Int? by mutableStateOf(null)
    var alpha: Float by mutableFloatStateOf(1f)
    var isSelected: Boolean by mutableStateOf(false)

    fun setText(value: CharSequence?) {
        text = value?.toString() ?: ""
    }

    fun setText(resId: Int) {
        textRes = resId
    }

    fun append(value: CharSequence?) {
        if (value != null) text += value.toString()
    }

    fun setTextColor(color: Int) {
        textColorInt = color
    }

    fun setBackgroundResource(resId: Int) {
        backgroundRes = resId
    }

    @Composable
    fun displayText(): String =
        textRes?.let { stringResource(it) } ?: text
}

/** Campo editable observable (sustituye EditText). */
open class ComposeEditState(initial: String = "") :
    ComposeTextState(initial) {
    var hint: String by mutableStateOf("")
    /** Se invoca al editar el usuario en el campo Compose. */
    var afterTextChanged: (() -> Unit)? = null
    var onEditorAction: (() -> Unit)? = null
}

/** Casilla observable (sustituye CheckBox). */
class ComposeCheckState(
    initialChecked: Boolean = false,
    initialText: String = ""
) : ComposeTextState(initialText) {
    var isChecked: Boolean by mutableStateOf(initialChecked)
    var onCheckedChanged: ((Boolean) -> Unit)? = null
}

/** Boton conmutador observable (sustituye ToggleButton). */
class ComposeToggleState(
    val textOn: String,
    val textOff: String
) : ComposeTextState(textOff) {
    var isChecked: Boolean by mutableStateOf(false)
}

/** Imagen observable (sustituye ImageView). */
class ComposeImageState(initialRes: Int? = null) {
    var imageRes: Int? by mutableStateOf(initialRes)
    var visibility: Int by mutableIntStateOf(View.VISIBLE)
    var isEnabled: Boolean by mutableStateOf(true)
    var alpha: Float by mutableFloatStateOf(1f)
    var tintInt: Int? by mutableStateOf(null)

    fun setImageResource(resId: Int) {
        imageRes = resId
    }

    fun setColorFilter(color: Int) {
        tintInt = color
    }
}

/** Progreso observable (sustituye ProgressBar). */
class ComposeProgressState {
    var progress: Int by mutableIntStateOf(0)
    var max: Int by mutableIntStateOf(100)
    var visibility: Int by mutableIntStateOf(View.VISIBLE)
    var isIndeterminate: Boolean by mutableStateOf(false)
}

/**
 * Selector observable (sustituye Spinner + adaptador).
 * setSelection avisa al oyente igual que el Spinner clasico.
 */
class ComposeSpinnerState<T>(initial: List<T> = emptyList()) {
    var items: List<T> by mutableStateOf(initial)
    var selectedItemPosition: Int by mutableIntStateOf(0)
    var visibility: Int by mutableIntStateOf(View.VISIBLE)
    var isEnabled: Boolean by mutableStateOf(true)
    var onItemSelected: ((Int) -> Unit)? = null

    val selectedItem: T?
        get() = items.getOrNull(selectedItemPosition)

    @JvmName("setItemsState")
    fun setItems(newItems: List<T>) {
        items = newItems
        if (selectedItemPosition >= newItems.size)
            selectedItemPosition = 0
    }

    fun setSelection(position: Int) {
        if (position < 0) return
        val changed = position != selectedItemPosition
        selectedItemPosition = position
        if (changed) onItemSelected?.invoke(position)
    }
}

/** Radar Compose: anillos, barrido girando solo en marcha y blips. */
class ComposeRadarState {
    var running: Boolean by mutableStateOf(false)
    var blips: Int by mutableIntStateOf(0)
    var visibility: Int by mutableIntStateOf(View.VISIBLE)

    @JvmName("setRunningState")
    fun setRunning(value: Boolean) {
        running = value
    }

    @JvmName("setBlipsState")
    fun setBlips(count: Int) {
        blips = count.coerceIn(0, 12)
    }
}

/** Mini-grafica Compose: linea con puntos o barras. */
class ComposeSparkState {
    val values: SnapshotStateList<Float> = mutableStateListOf()
    var bars: Boolean by mutableStateOf(false)
    var visibility: Int by mutableIntStateOf(View.VISIBLE)

    @JvmName("setBarsState")
    fun setBars(value: Boolean) {
        bars = value
    }

    fun setValues(newValues: List<Float>?) {
        values.clear()
        if (newValues != null) values.addAll(newValues)
    }
}

/** Anillo de confianza Compose. */
class ComposeRingState {
    var percent: Int by mutableIntStateOf(0)
    var visibility: Int by mutableIntStateOf(View.VISIBLE)

    @JvmName("setPercentState")
    fun setPercent(value: Int) {
        percent = value.coerceIn(0, 100)
    }
}

/** Barra de riesgo Compose por severidades reales. */
class ComposeRiskState {
    var critical: Int by mutableIntStateOf(0)
    var high: Int by mutableIntStateOf(0)
    var medium: Int by mutableIntStateOf(0)
    var low: Int by mutableIntStateOf(0)
    var visibility: Int by mutableIntStateOf(View.VISIBLE)

    fun setCounts(
        criticalCount: Int, highCount: Int,
        mediumCount: Int, lowCount: Int
    ) {
        critical = max(0, criticalCount)
        high = max(0, highCount)
        medium = max(0, mediumCount)
        low = max(0, lowCount)
    }
}

/** Mapa esquematico de ruta Compose (arco y saltos reales). */
class ComposeTraceMapState {
    var hopCount: Int by mutableIntStateOf(0)
    var visibility: Int by mutableIntStateOf(View.VISIBLE)

    @JvmName("setHopCountState")
    fun setHopCount(count: Int) {
        hopCount = max(0, count)
    }
}

/** Barras de latencia Compose por salto. */
class ComposeLatencyState {
    val values: SnapshotStateList<Float> = mutableStateListOf()
    var visibility: Int by mutableIntStateOf(View.VISIBLE)

    fun setValues(newValues: List<Float>?) {
        values.clear()
        if (newValues != null) values.addAll(newValues)
    }
}

/**
 * Registro en vivo Compose: misma consola con hora, recorte
 * a 300 lineas y autoscroll que gui.LiveLog, sin ids XML.
 */
class ComposeLiveLog(private val activity: Activity) {
    var text: String by mutableStateOf("")
    private var lines = 0

    fun log(message: String?) {
        if (message == null) return
        val stamp = SimpleDateFormat(
            "HH:mm:ss", Locale.ROOT
        ).format(Date())
        activity.runOnUiThread {
            if (lines >= MAX_LINES) {
                val current = text
                val cut = current.indexOf(
                    '\n', current.length / 2
                )
                if (cut > 0) text = current.substring(cut + 1)
                lines = MAX_LINES / 2
            }
            text = if (lines > 0)
                text + "\n[" + stamp + "] " + message
            else "[" + stamp + "] " + message
            lines++
        }
    }

    fun clear() {
        activity.runOnUiThread {
            text = ""
            lines = 0
        }
    }

    companion object {
        private const val MAX_LINES = 300
    }
}

/** Pantalla de plugin: fondo, scroll opcional y barra inferior. */
@Composable
fun PluginScreen(
    activity: Activity,
    scroll: Boolean = true,
    bottomNav: Boolean = true,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(PluginColors.Background)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .then(
                    if (scroll)
                        Modifier.verticalScroll(
                            rememberScrollState()
                        )
                    else Modifier
                )
                .padding(
                    start = 14.dp, top = 8.dp,
                    end = 14.dp, bottom = 14.dp
                ),
            content = content
        )
        if (bottomNav) PluginBottomNav(activity)
    }
}

/** Cabecera con volver, titulo, subtitulo y accion derecha. */
@Composable
fun PluginHeader(
    title: String,
    subtitle: String,
    onBack: () -> Unit,
    rightText: String? = null,
    rightDescription: String? = null,
    onRight: (() -> Unit)? = null
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = "←",
            color = Color.White,
            fontSize = 24.sp,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .size(44.dp)
                .clickable { onBack() }
                .semantics { contentDescription = "Volver" }
                .padding(top = 6.dp)
        )
        Column(
            modifier = Modifier.weight(1f),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = title,
                color = Color.White,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (subtitle.isNotEmpty()) {
                Text(
                    text = subtitle,
                    color = PluginColors.Muted,
                    fontSize = 13.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        if (rightText != null && onRight != null) {
            Text(
                text = rightText,
                color = Color.White,
                fontSize = 24.sp,
                textAlign = TextAlign.Center,
                modifier = Modifier
                    .size(44.dp)
                    .clickable { onRight() }
                    .semantics {
                        contentDescription =
                            rightDescription ?: rightText
                    }
                    .padding(top = 6.dp)
            )
        } else {
            Spacer(Modifier.size(44.dp))
        }
    }
}

/** Tarjeta con relieve v4: degradado, borde tricolor, sombra y luz. */
@Composable
fun PluginCard(
    modifier: Modifier = Modifier,
    contentPadding: Dp = 14.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .csploitRelief()
            .padding(contentPadding),
        content = content
    )
}

/** Icono hex en caja verde con borde fosforescente. */
@Composable
fun PluginIconBox(
    iconRes: Int,
    size: Dp = 58.dp,
    iconPadding: Dp = 11.dp
) {
    Box(
        modifier = Modifier
            .size(size)
            .csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusControl),
                brush = Brush.linearGradient(listOf(
                    PluginColors.IconBg,
                    CSploitTokens.SecondaryContainer)),
                elevation = 6.dp
            )
            .padding(iconPadding),
        contentAlignment = Alignment.Center
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = null,
            modifier = Modifier.fillMaxSize(),
            contentScale = ContentScale.Fit
        )
    }
}

/** Texto ligado a un estado, con su color/visibilidad reales. */
@Composable
fun StateText(
    state: ComposeTextState,
    color: Color = Color.White,
    fontSize: TextUnit = 14.sp,
    fontWeight: FontWeight? = null,
    fontFamily: FontFamily? = null,
    maxLines: Int = Int.MAX_VALUE,
    textAlign: TextAlign? = null,
    modifier: Modifier = Modifier,
    letterSpacing: TextUnit = TextUnit.Unspecified
) {
    if (state.visibility == View.GONE) return
    Text(
        text = state.displayText(),
        color = state.textColorInt?.let { Color(it) } ?: color,
        fontSize = fontSize,
        fontWeight = fontWeight,
        fontFamily = fontFamily,
        maxLines = maxLines,
        overflow = TextOverflow.Ellipsis,
        textAlign = textAlign,
        letterSpacing = letterSpacing,
        modifier = modifier.alpha(
            if (state.visibility == View.INVISIBLE) 0f
            else state.alpha
        )
    )
}

/** Chip de estado (fondo oscuro, borde verde). */
@Composable
fun StateChip(
    state: ComposeTextState,
    color: Color = PluginColors.Phosphor,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null
) {
    if (state.visibility == View.GONE) return
    Box(
        modifier = modifier.csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusChip),
                brush = Brush.horizontalGradient(listOf(
                    PluginColors.ChipBg,
                    CSploitTokens.CardVioletBottom)),
                elevation = 4.dp,
                borderBrush = CSploitTokens.accentBrush(alpha = 0.55f)
            )
            .then(
                if (onClick != null)
                    Modifier.clickable { onClick() }
                else Modifier
            )
            .padding(horizontal = 11.dp, vertical = 4.dp)
    ) {
        StateText(
            state, color = color, fontSize = 13.sp,
            fontWeight = FontWeight.Bold
        )
    }
}

/** Titulo de seccion blanco en negrita. */
@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        color = Color.White,
        fontSize = 15.sp,
        fontWeight = FontWeight.Bold,
        modifier = modifier
    )
}

/** Etiqueta de campo atenuada. */
@Composable
fun FieldLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        color = PluginColors.Muted,
        fontSize = 13.sp,
        modifier = modifier
    )
}

/** Boton primario fosforescente, texto oscuro. */
@Composable
fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    height: Dp = 52.dp
) {
    Box(
        modifier = modifier
            .height(height)
            .csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusControl),
                brush = if (enabled) CSploitTokens.accentBrush()
                else Brush.horizontalGradient(listOf(
                    PluginColors.BorderDim,
                    PluginColors.BorderDim)),
                elevation = if (enabled) 8.dp else 0.dp,
                borderBrush = CSploitTokens.accentBrush(
                    alpha = if (enabled) 1f else 0.3f)
            )
            .clickable(enabled = enabled) { onClick() }
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = if (enabled) PluginColors.OnPhosphor
            else PluginColors.Muted,
            fontSize = 16.sp,
            fontWeight = FontWeight.Bold,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/** Boton con borde, fondo transparente. */
@Composable
fun OutlineButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    height: Dp = 52.dp,
    textColor: Color = Color.White
) {
    Box(
        modifier = modifier
            .height(height)
            .csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusControl),
                brush = CSploitTokens.controlBrush(),
                elevation = 6.dp,
                borderBrush = if (enabled)
                    Brush.horizontalGradient(listOf(
                        PluginColors.Cyan, PluginColors.Violet))
                else Brush.horizontalGradient(listOf(
                    PluginColors.BorderDim,
                    PluginColors.BorderDim))
            )
            .clickable(enabled = enabled) { onClick() }
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = if (enabled) textColor
            else PluginColors.Hint,
            fontSize = 15.sp,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/** Chip seleccionable de protocolo/modo (TCP/UDP, filtros...). */
@Composable
fun SelectChip(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    height: Dp = 42.dp
) {
    Box(
        modifier = modifier
            .height(height)
            .csploitRelief(
                shape = RoundedCornerShape(
                    CSploitTokens.RadiusChip),
                brush = if (selected) CSploitTokens.accentBrush()
                else Brush.horizontalGradient(listOf(
                    PluginColors.ChipBg,
                    CSploitTokens.CardVioletBottom)),
                elevation = if (selected) 7.dp else 4.dp,
                borderBrush = CSploitTokens.accentBrush(
                    alpha = if (selected) 1f else 0.5f)
            )
            .clickable { onClick() }
            .padding(horizontal = 8.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = if (selected) PluginColors.OnPhosphor
            else Color.White,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/** Campo de texto Compose con el fondo chip/consola del diseno. */
@Composable
fun PluginTextField(
    state: ComposeEditState,
    modifier: Modifier = Modifier,
    hint: String = "",
    singleLine: Boolean = true,
    keyboardType: KeyboardType = KeyboardType.Text,
    monospace: Boolean = false,
    textColor: Color = Color.White,
    fontSize: TextUnit = 15.sp,
    height: Dp? = 48.dp,
    readOnly: Boolean = false,
    selectable: Boolean = false,
    imeAction: androidx.compose.ui.text.input.ImeAction =
        androidx.compose.ui.text.input.ImeAction.Default,
    onImeAction: (() -> Unit)? = null
) {
    if (state.visibility == View.GONE) return
    val shape = RoundedCornerShape(CSploitTokens.RadiusControl)
    Box(
        modifier = modifier
            .then(
                if (height != null) Modifier.height(height)
                else Modifier.heightIn(min = 48.dp)
            )
            .csploitRelief(
                shape = shape,
                brush = Brush.linearGradient(listOf(
                    if (singleLine) PluginColors.ChipBg
                    else PluginColors.ConsoleBg,
                    CSploitTokens.CardBlueMid)),
                elevation = 5.dp,
                borderBrush = CSploitTokens.accentBrush(alpha = 0.55f)
            )
            .padding(horizontal = 12.dp, vertical = 10.dp)
    ) {
        if (state.text.isEmpty()) {
            Text(
                text = if (hint.isNotEmpty()) hint else state.hint,
                color = PluginColors.Hint,
                fontSize = fontSize,
                fontFamily = if (monospace)
                    FontFamily.Monospace else null
            )
        }
        if (readOnly && selectable) {
            SelectionContainer {
                Text(
                    text = state.displayText(),
                    color = textColor,
                    fontSize = fontSize,
                    fontFamily = if (monospace)
                        FontFamily.Monospace else null,
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                )
            }
        } else {
            BasicTextField(
                value = state.text,
                onValueChange = { value ->
                    if (!readOnly) {
                        state.text = value
                        state.afterTextChanged?.invoke()
                    }
                },
                enabled = state.isEnabled && !readOnly,
                singleLine = singleLine,
                textStyle = TextStyle(
                    color = textColor,
                    fontSize = fontSize,
                    fontFamily = if (monospace)
                        FontFamily.Monospace
                    else FontFamily.Default
                ),
                keyboardOptions = KeyboardOptions(
                    keyboardType = keyboardType,
                    imeAction = imeAction
                ),
                keyboardActions = KeyboardActions(
                    onSend = { onImeAction?.invoke() },
                    onDone = { onImeAction?.invoke() },
                    onSearch = { onImeAction?.invoke() }
                ),
                cursorBrush = SolidColor(PluginColors.Phosphor),
                modifier = Modifier.fillMaxSize()
            )
        }
    }
}

/** Desplegable Compose que sustituye al Spinner clasico. */
@Composable
fun <T> PluginDropdown(
    state: ComposeSpinnerState<T>,
    modifier: Modifier = Modifier,
    label: (T) -> String = { it.toString() },
    height: Dp = 48.dp,
    itemColor: ((T) -> Color?)? = null
) {
    if (state.visibility == View.GONE) return
    var expanded by remember { mutableStateOf(false) }
    Box(modifier = modifier) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(height)
                .csploitRelief(
                    shape = RoundedCornerShape(
                        CSploitTokens.RadiusControl),
                    brush = Brush.horizontalGradient(listOf(
                        PluginColors.ChipBg,
                        CSploitTokens.CardVioletBottom)),
                    elevation = 5.dp,
                    borderBrush = CSploitTokens.accentBrush(
                        alpha = 0.55f)
                )
                .clickable(enabled = state.isEnabled) {
                    expanded = true
                }
                .padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = state.selectedItem?.let(label) ?: "",
                color = if (state.isEnabled) Color.White
                else PluginColors.Hint,
                fontSize = 15.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Text(
                text = "▾",
                color = PluginColors.Phosphor,
                fontSize = 16.sp
            )
        }
        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false }
        ) {
            state.items.forEachIndexed { index, item ->
                DropdownMenuItem(
                    text = {
                        Text(
                            text = label(item),
                            color = itemColor?.invoke(item)
                                ?: if (
                                    index ==
                                    state.selectedItemPosition
                                ) PluginColors.Phosphor
                                else MaterialTheme
                                    .colorScheme.onSurface
                        )
                    },
                    onClick = {
                        expanded = false
                        state.setSelection(index)
                    }
                )
            }
        }
    }
}

/** Casilla Compose con etiqueta. */
@Composable
fun PluginCheckBox(
    state: ComposeCheckState,
    modifier: Modifier = Modifier,
    label: String? = null
) {
    if (state.visibility == View.GONE) return
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clickable(enabled = state.isEnabled) {
                state.isChecked = !state.isChecked
                state.onCheckedChanged?.invoke(state.isChecked)
            }
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(24.dp)
                .csploitRelief(
                    shape = RoundedCornerShape(
                        CSploitTokens.RadiusSmall),
                    brush = if (state.isChecked)
                        CSploitTokens.accentDiagonalBrush()
                    else Brush.linearGradient(listOf(
                        PluginColors.ChipBg,
                        CSploitTokens.CardBlueMid)),
                    elevation = 3.dp,
                    borderBrush = CSploitTokens.accentBrush(
                        alpha = 0.6f)
                ),
            contentAlignment = Alignment.Center
        ) {
            if (state.isChecked) {
                Text(
                    text = "✓",
                    color = PluginColors.OnPhosphor,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }
        Spacer(Modifier.width(10.dp))
        Text(
            text = label ?: state.displayText(),
            color = Color.White,
            fontSize = 15.sp
        )
    }
}

/** Barra de progreso determinada/indeterminada del estado. */
@Composable
fun PluginProgress(
    state: ComposeProgressState,
    modifier: Modifier = Modifier
) {
    if (state.visibility == View.GONE) return
    if (state.isIndeterminate) {
        LinearProgressIndicator(
            modifier = modifier.fillMaxWidth(),
            color = PluginColors.Phosphor,
            trackColor = PluginColors.BorderDim
        )
    } else {
        LinearProgressIndicator(
            progress = {
                if (state.max > 0)
                    (state.progress.toFloat() / state.max)
                        .coerceIn(0f, 1f)
                else 0f
            },
            modifier = modifier.fillMaxWidth(),
            color = PluginColors.Phosphor,
            trackColor = PluginColors.BorderDim
        )
    }
}

/** Panel REGISTRO EN VIVO con autoscroll. */
@Composable
fun LiveLogPanel(
    log: ComposeLiveLog?,
    modifier: Modifier = Modifier
) {
    val scroll = rememberScrollState()
    val text = log?.text ?: ""
    LaunchedEffect(text) {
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
                    PluginColors.Cyan, PluginColors.Violet))
            )
            .padding(horizontal = 12.dp, vertical = 8.dp)
    ) {
        Text(
            text = "REGISTRO EN VIVO",
            color = MaterialTheme.colorScheme.secondary,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.3.sp
        )
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(72.dp)
                .padding(top = 4.dp)
                .verticalScroll(scroll)
        ) {
            SelectionContainer {
                Text(
                    text = text,
                    color = MaterialTheme.colorScheme.primary,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }
}

/**
 * Barra inferior Compose (Dispositivos/Red/escaneo central/
 * Herramientas/Ajustes) con las mismas acciones reales que
 * gui.BottomNav: el centro lleva a Dispositivos y arranca el
 * escaneo, y solo gira/pulsa con escaneo real confirmado.
 */
@Composable
fun PluginBottomNav(
    activity: Activity,
    selected: Int = BottomNav.TOOLS
) {
    var scanning by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        while (true) {
            scanning = try {
                Services.getNetworkRadar()
                    .isUserScanConfirmed() ||
                    LanSweepScanner.isRunning()
            } catch (t: Throwable) {
                LanSweepScanner.isRunning()
            }
            delay(500L)
        }
    }
    Box(modifier = Modifier.fillMaxWidth()) {
        Row(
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
                .padding(
                    start = 8.dp, top = 8.dp,
                    end = 8.dp, bottom = 10.dp
                ),
            verticalAlignment = Alignment.CenterVertically
        ) {
            BottomNavItem(
                iconRes = R.drawable.ic_ui_home,
                labelRes = R.string.ui_devices,
                selected = selected == BottomNav.DEVICES
            ) { navigateBottomNav(activity, BottomNav.DEVICES, selected) }
            BottomNavItem(
                iconRes = R.drawable.ic_ui_globe,
                labelRes = R.string.ui_network,
                selected = selected == BottomNav.NETWORK
            ) { navigateBottomNav(activity, BottomNav.NETWORK, selected) }
            Spacer(Modifier.weight(1f))
            BottomNavItem(
                iconRes = R.drawable.ic_ui_tools,
                labelRes = R.string.ui_tools,
                selected = selected == BottomNav.TOOLS
            ) { navigateBottomNav(activity, BottomNav.TOOLS, selected) }
            BottomNavItem(
                iconRes = R.drawable.ic_ui_settings,
                labelRes = R.string.ui_settings_short,
                selected = selected == BottomNav.SETTINGS
            ) {
                navigateBottomNav(
                    activity, BottomNav.SETTINGS, selected
                )
            }
        }
        CenterScanButton(
            scanning = scanning,
            modifier = Modifier
                .align(Alignment.TopCenter)
                .offset(y = 0.dp)
        ) {
            AppLog.button("Barra inferior: escaneo central")
            val intent = Intent(
                activity, MainActivity::class.java
            )
            intent.addFlags(
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP
            )
            intent.putExtra(
                MainActivity.EXTRA_START_NETWORK_SCAN, true
            )
            activity.startActivity(intent)
        }
    }
}

private fun navigateBottomNav(
    activity: Activity, index: Int, selected: Int
) {
    if (index == selected) return
    val names = arrayOf(
        "Dispositivos", "Red", "Herramientas", "Ajustes"
    )
    AppLog.navigation("Barra inferior → " + names[index])
    when (index) {
        BottomNav.DEVICES -> {
            val intent = Intent(
                activity, MainActivity::class.java
            )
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
                val intent = Intent(
                    activity, MainActivity::class.java
                )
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

@Composable
private fun RowScope.BottomNavItem(
    iconRes: Int,
    labelRes: Int,
    selected: Boolean,
    onClick: () -> Unit
) {
    val tint = if (selected) PluginColors.OnPhosphor
    else MaterialTheme.colorScheme.onSurfaceVariant
    Column(
        modifier = Modifier
            .weight(1f)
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
            .clickable { onClick() },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = stringResource(labelRes),
            modifier = Modifier.size(24.dp),
            colorFilter = androidx.compose.ui.graphics
                .ColorFilter.tint(tint)
        )
        Text(
            text = stringResource(labelRes),
            color = tint,
            fontSize = 11.sp,
            modifier = Modifier.padding(top = 2.dp)
        )
    }
}

@Composable
private fun CenterScanButton(
    scanning: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val transition = rememberInfiniteTransition(
        label = "scanCenter"
    )
    val angle by transition.animateFloat(
        initialValue = -45f,
        targetValue = 315f,
        animationSpec = infiniteRepeatable(
            animation = tween(4500),
            repeatMode = RepeatMode.Restart
        ),
        label = "sweep"
    )
    val pulse by transition.animateFloat(
        initialValue = 1f,
        targetValue = 1.07f,
        animationSpec = infiniteRepeatable(
            animation = tween(650),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulse"
    )
    Box(
        modifier = modifier
            .size(64.dp)
            .scale(if (scanning) pulse else 1f)
            .shadow(12.dp, CircleShape, clip = false,
                spotColor = PluginColors.Phosphor)
            .clip(CircleShape)
            .background(CSploitTokens.accentDiagonalBrush())
            .background(CSploitTokens.highlightBrush(), CircleShape)
            .border(
                4.dp, MaterialTheme.colorScheme.background,
                CircleShape
            )
            .clickable { onClick() }
            .semantics {
                contentDescription =
                    if (scanning) "Escaneando la red…"
                    else "Escanear"
            }
            .padding(13.dp),
        contentAlignment = Alignment.Center
    ) {
        RadarCanvas(
            running = scanning,
            blips = 0,
            fixedAngle = if (scanning) angle else -45f,
            sweepColor = PluginColors.OnPhosphor,
            ringColor = PluginColors.OnPhosphor.copy(alpha = 0.55f),
            modifier = Modifier.fillMaxSize()
        )
    }
}

/** Radar: anillos, barrido y un punto por hallazgo confirmado. */
@Composable
fun RadarCanvas(
    state: ComposeRadarState,
    modifier: Modifier = Modifier
) {
    if (state.visibility == View.GONE) return
    val transition = rememberInfiniteTransition(label = "radar")
    val angle by transition.animateFloat(
        initialValue = -45f,
        targetValue = 315f,
        animationSpec = infiniteRepeatable(
            animation = tween(4500),
            repeatMode = RepeatMode.Restart
        ),
        label = "radarSweep"
    )
    RadarCanvas(
        running = state.running,
        blips = state.blips,
        fixedAngle = if (state.running) angle else -45f,
        sweepColor = PluginColors.Phosphor,
        ringColor = PluginColors.Border,
        modifier = modifier
    )
}

@Composable
private fun RadarCanvas(
    running: Boolean,
    blips: Int,
    fixedAngle: Float,
    sweepColor: Color,
    ringColor: Color,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier) {
        val cx = size.width / 2f
        val cy = size.height / 2f
        val radius = min(size.width, size.height) / 2f - 3f
        if (radius <= 0) return@Canvas
        for (i in 1..4) {
            drawCircle(
                color = if (i == 4) sweepColor else ringColor,
                radius = radius * i / 4f,
                center = Offset(cx, cy),
                style = Stroke(
                    width = if (i == 4) 2f else 1.2f
                )
            )
        }
        drawLine(
            PluginColors.BorderDim,
            Offset(cx - radius, cy), Offset(cx + radius, cy),
            strokeWidth = 1f
        )
        drawLine(
            PluginColors.BorderDim,
            Offset(cx, cy - radius), Offset(cx, cy + radius),
            strokeWidth = 1f
        )
        drawArc(
            color = sweepColor.copy(alpha = 0.2f),
            startAngle = fixedAngle - 42f,
            sweepAngle = 42f,
            useCenter = true,
            topLeft = Offset(cx - radius, cy - radius),
            size = Size(radius * 2, radius * 2)
        )
        val rad = Math.toRadians(fixedAngle.toDouble())
        drawLine(
            sweepColor,
            Offset(cx, cy),
            Offset(
                cx + cos(rad).toFloat() * radius,
                cy + sin(rad).toFloat() * radius
            ),
            strokeWidth = 2.4f
        )
        for (i in 0 until blips) {
            val a = Math.toRadians((-80 + i * 47).toDouble())
            val d = radius * (0.35f + 0.18f * (i % 4))
            drawCircle(
                sweepColor, radius = 3.2f,
                center = Offset(
                    cx + cos(a).toFloat() * d,
                    cy + sin(a).toFloat() * d
                )
            )
        }
        drawCircle(
            sweepColor, radius = 3.6f,
            center = Offset(cx, cy)
        )
        @Suppress("UNUSED_EXPRESSION") running
    }
}

/** Mini-grafica de valores reales (linea o barras). */
@Composable
fun SparkCanvas(
    state: ComposeSparkState,
    modifier: Modifier = Modifier
) {
    if (state.visibility == View.GONE) return
    val values = state.values.toList()
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        if (w <= 0 || h <= 0) return@Canvas
        drawLine(
            PluginColors.BorderDim, Offset(0f, h - 2f),
            Offset(w, h - 2f), strokeWidth = 1f
        )
        if (values.isEmpty()) {
            drawLine(
                CSploitTokens.GridMid, Offset(0f, h * 0.72f),
                Offset(w, h * 0.72f), strokeWidth = 1f
            )
            return@Canvas
        }
        var maxValue = 1f
        for (value in values) maxValue = max(maxValue, value)
        if (state.bars) {
            val count = max(values.size, 8)
            val slot = w / count
            values.forEachIndexed { i, value ->
                val barHeight = if (value <= 0) 3f
                else max(5f, (h - 8f) * value / maxValue)
                drawRect(
                    color = if (value <= 0)
                        CSploitTokens.GridSoft
                    else PluginColors.Phosphor,
                    topLeft = Offset(
                        i * slot + slot * 0.24f,
                        h - 2f - barHeight
                    ),
                    size = Size(slot * 0.52f, barHeight)
                )
            }
            return@Canvas
        }
        val count = values.size
        val path = Path()
        val points = values.mapIndexed { i, value ->
            val x = if (count == 1) w / 2f
            else 4f + (w - 8f) * i / (count - 1f)
            val y = h - 5f - (h - 12f) * value / maxValue
            Offset(x, y)
        }
        points.forEachIndexed { i, point ->
            if (i == 0) path.moveTo(point.x, point.y)
            else path.lineTo(point.x, point.y)
        }
        drawPath(
            path, PluginColors.Phosphor,
            style = Stroke(width = 2.2f)
        )
        points.forEach { point ->
            drawCircle(
                PluginColors.Phosphor, radius = 3f,
                center = point
            )
        }
    }
}

/** Anillo de confianza proporcional al porcentaje real. */
@Composable
fun RingCanvas(
    state: ComposeRingState,
    modifier: Modifier = Modifier
) {
    if (state.visibility == View.GONE) return
    Canvas(modifier = modifier) {
        val side = min(size.width, size.height)
        val stroke = max(5f, side * 0.09f)
        val inset = stroke / 2f + 2f
        val topLeft = Offset(
            (size.width - side) / 2f + inset,
            (size.height - side) / 2f + inset
        )
        val arcSize = Size(side - inset * 2, side - inset * 2)
        drawArc(
            color = CSploitTokens.GridDim,
            startAngle = 0f, sweepAngle = 360f,
            useCenter = false, topLeft = topLeft,
            size = arcSize,
            style = Stroke(width = stroke, cap = StrokeCap.Round)
        )
        if (state.percent > 0) {
            drawArc(
                color = PluginColors.Phosphor,
                startAngle = -90f,
                sweepAngle = state.percent * 3.6f,
                useCenter = false, topLeft = topLeft,
                size = arcSize,
                style = Stroke(
                    width = stroke, cap = StrokeCap.Round
                )
            )
        }
    }
}

/** Barra de riesgo por severidades. */
@Composable
fun RiskCanvas(
    state: ComposeRiskState,
    modifier: Modifier = Modifier
) {
    if (state.visibility == View.GONE) return
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        if (w <= 0 || h <= 0) return@Canvas
        drawRoundRect(
            color = CSploitTokens.GridDim,
            cornerRadius = CornerRadius(h / 2f, h / 2f)
        )
        val counts = intArrayOf(
            state.critical, state.high,
            state.medium, state.low
        )
        val total = counts.sum()
        if (total == 0) return@Canvas
        val colors = listOf(
            PluginColors.Red, PluginColors.Orange,
            PluginColors.Amber, PluginColors.Phosphor
        )
        var x = 0f
        val gap = 3f
        counts.forEachIndexed { i, count ->
            if (count == 0) return@forEachIndexed
            val segment = w * count / total
            val right = min(w, x + segment)
            drawRoundRect(
                color = colors[i],
                topLeft = Offset(x, 0f),
                size = Size(max(4f, right - gap - x), h),
                cornerRadius = CornerRadius(h / 2f, h / 2f)
            )
            x += segment
        }
    }
}

/** Mapa esquematico: puntos, arco y nodos por salto real. */
@Composable
fun TraceMapCanvas(
    state: ComposeTraceMapState,
    modifier: Modifier = Modifier
) {
    if (state.visibility == View.GONE) return
    val dots = remember {
        val random = java.util.Random(72808L)
        val list = mutableListOf<Offset>()
        repeat(520) {
            val x = random.nextFloat()
            val y = 0.12f + random.nextFloat() * 0.72f
            val land = (x < 0.28f && y > 0.2f && y < 0.72f) ||
                (x > 0.38f && x < 0.62f && y > 0.16f && y < 0.62f) ||
                (x > 0.62f && y > 0.22f && y < 0.78f)
            if (land) list.add(Offset(x, y))
        }
        list
    }
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        drawRect(CSploitTokens.Background)
        val dotRadius = max(1.2f, w / 260f)
        dots.forEach { dot ->
            drawCircle(
                PluginColors.BorderDim, radius = dotRadius,
                center = Offset(dot.x * w, dot.y * h)
            )
        }
        val start = Offset(w * 0.10f, h * 0.42f)
        val control = Offset(w * 0.50f, h * 0.02f)
        val end = Offset(w * 0.88f, h * 0.74f)
        val arc = Path().apply {
            moveTo(start.x, start.y)
            quadraticTo(control.x, control.y, end.x, end.y)
        }
        drawPath(
            arc,
            PluginColors.Phosphor.copy(alpha = 0.33f),
            style = Stroke(
                width = max(7f, w / 55f), cap = StrokeCap.Round
            )
        )
        drawPath(
            arc, PluginColors.Phosphor,
            style = Stroke(
                width = max(2.5f, w / 150f),
                cap = StrokeCap.Round
            )
        )
        val hopCount = state.hopCount
        val nodes = max(2, min(9, hopCount + 1))
        val paint = android.graphics.Paint(
            android.graphics.Paint.ANTI_ALIAS_FLAG
        ).apply {
            textAlign = android.graphics.Paint.Align.CENTER
            typeface = android.graphics.Typeface.DEFAULT_BOLD
        }
        for (i in 0 until nodes) {
            val t = i / (nodes - 1).toFloat()
            val x = (1 - t) * (1 - t) * start.x +
                2 * (1 - t) * t * control.x + t * t * end.x
            val y = (1 - t) * (1 - t) * start.y +
                2 * (1 - t) * t * control.y + t * t * end.y
            drawCircle(
                CSploitTokens.OnAccent, radius = w / 34f,
                center = Offset(x, y)
            )
            drawCircle(
                PluginColors.Phosphor, radius = w / 34f,
                center = Offset(x, y),
                style = Stroke(width = 2f)
            )
            val label = if (i == 0) "•" else (
                if (hopCount == 0) i
                else max(1, (t * hopCount).roundToInt())
                ).toString()
            paint.color = 0xFFD9FFE2.toInt()
            paint.textSize = w / 34f
            drawContext.canvas.nativeCanvas.drawText(
                label, x, y + w / 95f, paint
            )
        }
        paint.textAlign = android.graphics.Paint.Align.LEFT
        paint.color = 0xFFD9FFE2.toInt()
        paint.textSize = w / 30f
        drawContext.canvas.nativeCanvas.drawText(
            "Local", w * 0.045f, h * 0.72f, paint
        )
        paint.color = 0xFF7FA98A.toInt()
        paint.textSize = w / 38f
        drawContext.canvas.nativeCanvas.drawText(
            if (hopCount == 0) "sin traza" else "origen",
            w * 0.045f, h * 0.84f, paint
        )
        paint.textAlign = android.graphics.Paint.Align.RIGHT
        paint.color = 0xFFD9FFE2.toInt()
        paint.textSize = w / 30f
        drawContext.canvas.nativeCanvas.drawText(
            "Destino", w * 0.96f, h * 0.88f, paint
        )
        paint.color = 0xFF7FA98A.toInt()
        paint.textSize = w / 38f
        drawContext.canvas.nativeCanvas.drawText(
            hopCount.toString() + " salto(s)",
            w * 0.96f, h * 0.98f, paint
        )
    }
}

/** Barras de latencia real por salto. */
@Composable
fun LatencyCanvas(
    state: ComposeLatencyState,
    modifier: Modifier = Modifier
) {
    if (state.visibility == View.GONE) return
    val values = state.values.toList()
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        drawRect(CSploitTokens.Background)
        drawRect(
            PluginColors.BorderDim,
            topLeft = Offset(0f, h - 2f),
            size = Size(w, 2f)
        )
        if (values.isEmpty()) {
            for (i in 0 until 28) {
                val x = (i + 0.5f) * w / 28f
                drawRect(
                    CSploitTokens.GridMid,
                    topLeft = Offset(x - 2f, h - 8f),
                    size = Size(4f, 5f)
                )
            }
            return@Canvas
        }
        var maxValue = 1f
        for (value in values) maxValue = max(maxValue, value)
        val bars = max(values.size, 18)
        val slot = w / bars
        values.forEachIndexed { i, value ->
            val barHeight = if (value <= 0) 4f
            else max(5f, (h - 10f) * value / maxValue)
            drawRect(
                color = if (value <= 0)
                    CSploitTokens.GridSoft
                else PluginColors.Phosphor,
                topLeft = Offset(
                    i * slot + slot * 0.22f, h - barHeight
                ),
                size = Size(slot * 0.56f, barHeight - 2f)
            )
        }
    }
}
