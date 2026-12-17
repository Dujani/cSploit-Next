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
import org.csploit.android.ui.compose.CSploitBottomNav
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
 * UI Compose pura compartida por las herramientas en el
 * rediseño Material 3 oscuro sobrio: cabecera con acciones
 * arriba y título grande debajo, tarjetas planas tonales
 * de radio 24, chips píldora, campos tonales, consola plana
 * y la navegación flotante única. Sin cambiar datos ni
 * acciones: los estados de abajo son estado Compose real
 * (mutableStateOf) que la lógica del plugin actualiza y la
 * pantalla lee.
 */
/**
 * Alias de los tokens del rediseño (CSploitTokens): sin
 * colores propios. PhosphorBright/PhosphorEnd se conservan
 * por compatibilidad y aliasan el acento sobrio.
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
                    start = 20.dp, top = 12.dp,
                    end = 20.dp, bottom = 20.dp
                ),
            content = content
        )
        if (bottomNav) PluginBottomNav(activity)
    }
}

/**
 * Cabecera de herramienta del rediseño: volver y acción
 * derecha como botones circulares tonales en la primera
 * fila; título grande y subtítulo debajo, alineados a la
 * izquierda (antes título centrado entre flechas).
 */
@Composable
fun PluginHeader(
    title: String,
    subtitle: String,
    onBack: () -> Unit,
    rightText: String? = null,
    rightDescription: String? = null,
    onRight: (() -> Unit)? = null
) {
    val colors = MaterialTheme.colorScheme
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(CircleShape)
                    .background(colors.surfaceContainerHigh)
                    .border(1.dp, colors.outlineVariant, CircleShape)
                    .clickable { onBack() }
                    .semantics { contentDescription = "Volver" },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "←",
                    color = colors.onSurface,
                    fontSize = 20.sp,
                    textAlign = TextAlign.Center
                )
            }
            Spacer(Modifier.weight(1f))
            if (rightText != null && onRight != null) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(colors.surfaceContainerHigh)
                        .border(
                            1.dp, colors.outlineVariant, CircleShape
                        )
                        .clickable { onRight() }
                        .semantics {
                            contentDescription =
                                rightDescription ?: rightText
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = rightText,
                        color = colors.onSurface,
                        fontSize = 20.sp,
                        textAlign = TextAlign.Center
                    )
                }
            }
        }
        Spacer(Modifier.height(16.dp))
        Text(
            text = title,
            color = colors.onSurface,
            style = MaterialTheme.typography.headlineMedium,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
        if (subtitle.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            Text(
                text = subtitle,
                color = colors.onSurfaceVariant,
                fontSize = 14.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

/** Tarjeta plana tonal del rediseño (radio 24). */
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
            .padding(if (contentPadding == 14.dp) 18.dp else contentPadding),
        content = content
    )
}

/** Icono en contenedor tonal primario. */
@Composable
fun PluginIconBox(
    iconRes: Int,
    size: Dp = 58.dp,
    iconPadding: Dp = 11.dp
) {
    Box(
        modifier = Modifier
            .size(size)
            .clip(RoundedCornerShape(CSploitTokens.RadiusControl))
            .background(MaterialTheme.colorScheme.primaryContainer)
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
    color: Color = Color.Unspecified,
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
        color = state.textColorInt?.let { Color(it) }
            ?: if (color == Color.Unspecified)
                MaterialTheme.colorScheme.onSurface else color,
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

/** Chip de estado píldora tonal. */
@Composable
fun StateChip(
    state: ComposeTextState,
    color: Color = PluginColors.Phosphor,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null
) {
    if (state.visibility == View.GONE) return
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(CSploitTokens.RadiusChip)
    Box(
        modifier = modifier
            .clip(shape)
            .background(colors.primaryContainer)
            .border(1.dp, colors.primary, shape)
            .then(
                if (onClick != null)
                    Modifier.clickable { onClick() }
                else Modifier
            )
            .padding(horizontal = 14.dp, vertical = 7.dp)
    ) {
        StateText(
            state, color = colors.onPrimaryContainer,
            fontSize = 13.sp, fontWeight = FontWeight.Bold
        )
    }
    @Suppress("UNUSED_EXPRESSION") color
}

/** Título de sección con barra de acento corta. */
@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .width(4.dp)
                .height(18.dp)
                .clip(RoundedCornerShape(2.dp))
                .background(colors.primary)
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = text,
            color = colors.onSurface,
            style = MaterialTheme.typography.titleMedium
        )
    }
}

/** Etiqueta de campo atenuada. */
@Composable
fun FieldLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        fontSize = 13.sp,
        fontWeight = FontWeight.Medium,
        modifier = modifier
    )
}

/** Botón primario sólido del rediseño. */
@Composable
fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    height: Dp = 52.dp
) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(CSploitTokens.RadiusControl)
    Box(
        modifier = modifier
            .height(height)
            .alpha(if (enabled) 1f else 0.5f)
            .clip(shape)
            .background(colors.primary)
            .clickable(enabled = enabled) { onClick() }
            .padding(horizontal = 16.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = colors.onPrimary,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/** Botón secundario tonal con contorno. */
@Composable
fun OutlineButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    height: Dp = 52.dp,
    textColor: Color = Color.Unspecified
) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(CSploitTokens.RadiusControl)
    Box(
        modifier = modifier
            .height(height)
            .alpha(if (enabled) 1f else 0.5f)
            .clip(shape)
            .background(colors.surfaceContainerHigh)
            .border(1.dp, colors.outline, shape)
            .clickable(enabled = enabled) { onClick() }
            .padding(horizontal = 16.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = if (!enabled) colors.onSurfaceVariant
                else if (textColor == Color.Unspecified)
                    colors.onSurface else textColor,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/** Chip seleccionable píldora (protocolo/modo/filtro). */
@Composable
fun SelectChip(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    height: Dp = 44.dp
) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(CSploitTokens.RadiusChip)
    Box(
        modifier = modifier
            .height(height)
            .clip(shape)
            .background(
                if (selected) colors.primaryContainer
                else colors.surfaceContainerHigh
            )
            .border(
                1.dp,
                if (selected) colors.primary
                else colors.outlineVariant,
                shape
            )
            .clickable { onClick() }
            .padding(horizontal = 14.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = if (selected) colors.onPrimaryContainer
                else colors.onSurfaceVariant,
            fontSize = 14.sp,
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
    textColor: Color = Color.Unspecified,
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
            .clip(shape)
            .background(
                if (singleLine)
                    MaterialTheme.colorScheme.surfaceContainerHigh
                else CSploitTokens.ConsoleBg
            )
            .border(
                1.dp, MaterialTheme.colorScheme.outlineVariant, shape
            )
            .padding(horizontal = 16.dp, vertical = 12.dp)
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
                    color = if (textColor == Color.Unspecified)
                        MaterialTheme.colorScheme.onSurface
                        else textColor,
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
                    color = if (textColor == Color.Unspecified)
                        MaterialTheme.colorScheme.onSurface
                        else textColor,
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
                .clip(RoundedCornerShape(CSploitTokens.RadiusControl))
                .background(
                    MaterialTheme.colorScheme.surfaceContainerHigh
                )
                .border(
                    1.dp, MaterialTheme.colorScheme.outlineVariant,
                    RoundedCornerShape(CSploitTokens.RadiusControl)
                )
                .clickable(enabled = state.isEnabled) {
                    expanded = true
                }
                .padding(horizontal = 16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = state.selectedItem?.let(label) ?: "",
                color = if (state.isEnabled) MaterialTheme.colorScheme.onSurface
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
            onDismissRequest = { expanded = false },
            modifier = Modifier
                .clip(RoundedCornerShape(20.dp))
                .background(
                    MaterialTheme.colorScheme.surfaceContainerHigh
                )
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
                .clip(RoundedCornerShape(CSploitTokens.RadiusSmall))
                .background(
                    if (state.isChecked)
                        MaterialTheme.colorScheme.primary
                    else MaterialTheme.colorScheme.surfaceContainerHigh
                )
                .border(
                    1.dp,
                    if (state.isChecked)
                        MaterialTheme.colorScheme.primary
                    else MaterialTheme.colorScheme.outline,
                    RoundedCornerShape(CSploitTokens.RadiusSmall)
                ),
            contentAlignment = Alignment.Center
        ) {
            if (state.isChecked) {
                Text(
                    text = "✓",
                    color = MaterialTheme.colorScheme.onPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }
        Spacer(Modifier.width(10.dp))
        Text(
            text = label ?: state.displayText(),
            color = MaterialTheme.colorScheme.onSurface,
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
            trackColor = MaterialTheme.colorScheme.surfaceContainerHighest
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
            trackColor = MaterialTheme.colorScheme.surfaceContainerHighest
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
            .clip(RoundedCornerShape(CSploitTokens.RadiusControl))
            .background(CSploitTokens.ConsoleBg)
            .border(
                1.dp, MaterialTheme.colorScheme.outlineVariant,
                RoundedCornerShape(CSploitTokens.RadiusControl)
            )
            .padding(horizontal = 14.dp, vertical = 10.dp)
    ) {
        Text(
            text = "REGISTRO EN VIVO",
            color = MaterialTheme.colorScheme.primary,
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
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }
}

/**
 * Barra inferior de herramientas: la navegación flotante
 * única del rediseño, con las mismas acciones reales
 * (el centro lleva a Dispositivos y arranca el escaneo, y
 * solo gira/pulsa con escaneo real confirmado).
 */
@Composable
fun PluginBottomNav(
    activity: Activity,
    selected: Int = BottomNav.TOOLS
) {
    @Suppress("UNUSED_EXPRESSION") activity
    CSploitBottomNav(selected = selected)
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
