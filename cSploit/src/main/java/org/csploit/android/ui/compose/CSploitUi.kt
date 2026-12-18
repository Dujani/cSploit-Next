package org.csploit.android.ui.compose

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.draw.scale
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R

/**
 * Piezas compartidas del rediseño Material 3 oscuro sobrio.
 *
 * Cambia el acomodo, no solo el color: la marca va sola en
 * su fila y las acciones en la fila de título siguiente;
 * cada sección abre con etiqueta (eyebrow) + título grande;
 * las estadísticas viven en baldosas tonales separadas en
 * vez de columnas con divisores verticales; las listas se
 * agrupan en tarjetas planas de radio 24 con borde
 * outlineVariant; chips y buscador son píldoras; el botón
 * primario es sólido y el secundario tonal con contorno.
 * Sin degradados neón ni bordes tricolor.
 */

// Alias de los tokens (CSploitTokens): sin colores propios.
val Phosphor get() = CSploitTokens.Phosphor
val PhosphorBrand get() = CSploitTokens.PhosphorBrand
val PhosphorSecondary get() = CSploitTokens.PhosphorSecondary
val WarningAmber get() = CSploitTokens.Amber
val AccentCyan get() = CSploitTokens.Cyan
val AccentViolet get() = CSploitTokens.Violet
val AccentMagenta get() = CSploitTokens.Magenta

/** Nombre aprobado: c fosforescente, resto en color de superficie. */
@Composable
fun CSploitBrandName(modifier: Modifier = Modifier) {
    val name = stringResource(R.string.app_name)
    val rest = MaterialTheme.colorScheme.onSurface
    Text(
        text = buildAnnotatedString {
            if (name.startsWith("c")) {
                withStyle(SpanStyle(color = PhosphorBrand)) { append("c") }
                append(name.substring(1))
            } else {
                append(name)
            }
        },
        color = rest,
        fontSize = 22.sp,
        fontWeight = FontWeight.Bold,
        maxLines = 1,
        modifier = modifier
    )
}

/**
 * Cabecera de pantalla del rediseño: etiqueta de sección en
 * mayúsculas, título grande y subtítulo opcional, con las
 * acciones a la derecha de esta fila (nunca junto a la
 * marca, que va sola en la fila anterior).
 */
@Composable
fun CSploitScreenHeader(
    eyebrow: String?,
    title: String,
    subtitle: String? = null,
    modifier: Modifier = Modifier,
    actions: @Composable () -> Unit = {}
) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            if (!eyebrow.isNullOrEmpty()) {
                Text(
                    text = eyebrow.uppercase(),
                    color = colors.primary,
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(4.dp))
            }
            Text(
                text = title,
                color = colors.onSurface,
                style = MaterialTheme.typography.headlineMedium,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            if (!subtitle.isNullOrEmpty()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = subtitle,
                    color = colors.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        actions()
    }
}

/**
 * Encabezado de sección dentro de una pantalla: barra de
 * acento corta + título, con acción opcional a la derecha.
 */
@Composable
fun CSploitSectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    trailing: @Composable () -> Unit = {}
) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .width(10.dp)
                .height(28.dp)
                .shadow(5.dp, RoundedCornerShape(5.dp), clip = false)
                .clip(RoundedCornerShape(5.dp))
                .background(
                    Brush.verticalGradient(
                        listOf(CSploitTokens.Phosphor, colors.primary)
                    )
                )
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = title,
            color = colors.onSurface,
            style = MaterialTheme.typography.titleLarge,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        trailing()
    }
}

/**
 * Baldosa de estadística: valor grande sobre etiqueta, en
 * superficie tonal propia. Sustituye las columnas con
 * divisores verticales dentro de una misma tarjeta.
 */
@Composable
fun CSploitStatTile(
    value: String,
    label: String,
    modifier: Modifier = Modifier,
    iconRes: Int = 0,
    valueColor: Color = MaterialTheme.colorScheme.onSurface
) {
    val colors = MaterialTheme.colorScheme
    Column(
        modifier = modifier
            .shadow(6.dp, RoundedCornerShape(CSploitTokens.RadiusControl), clip = false)
            .clip(RoundedCornerShape(CSploitTokens.RadiusControl))
            .background(CSploitTokens.controlBrush())
            .border(
                1.dp, CSploitTokens.reliefBorderBrush(),
                RoundedCornerShape(CSploitTokens.RadiusControl)
            )
            .padding(horizontal = 12.dp, vertical = 10.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (iconRes != 0) {
                Image(
                    painter = painterResource(iconRes),
                    contentDescription = null,
                    modifier = Modifier.size(16.dp),
                    contentScale = ContentScale.Fit
                )
                Spacer(Modifier.width(6.dp))
            }
            Text(
                text = value,
                color = valueColor,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.height(2.dp))
        Text(
            text = label,
            color = colors.onSurfaceVariant,
            fontSize = 12.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Tarjeta plana del rediseño: superficie tonal, radio 24,
 * borde outlineVariant. [gradient] marca la tarjeta
 * protagonista (contenedor primario) y [design04] la
 * destacada con tinte verdoso leve; ya no hay degradados.
 */
@Composable
fun CSploitCard(
    modifier: Modifier = Modifier,
    gradient: Boolean = false,
    design04: Boolean = false,
    onClick: (() -> Unit)? = null,
    contentPadding: Dp = 18.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(CSploitTokens.RadiusCard)
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    var box = modifier
        .scale(if (pressed && onClick != null) 0.98f else 1f)
        .csploitRelief(
        shape = shape,
        brush = when {
            gradient -> CSploitTokens.cardContainerBrush()
            design04 -> CSploitTokens.cardTintedBrush()
            else -> CSploitTokens.cardBrush()
        }
    )
    if (onClick != null)
        box = box.clickable(
            interactionSource = interaction, indication = null,
            role = Role.Button
        ) { onClick() }
    Column(modifier = box.padding(contentPadding), content = content)
}

enum class ChipKind { SELECTED, NEUTRAL, ONLINE, AMBER, FILTER, FILTER_SELECTED }

/**
 * Chip píldora tonal: seleccionado en contenedor primario
 * con texto claro, estado en línea con punto de acento,
 * filtro neutro con contorno. Sin degradados.
 */
@Composable
fun CSploitChip(
    text: String,
    kind: ChipKind,
    modifier: Modifier = Modifier,
    iconRes: Int = 0,
    enabled: Boolean = true,
    onClick: (() -> Unit)? = null
) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(CSploitTokens.RadiusChip)
    val selected = kind == ChipKind.SELECTED ||
        kind == ChipKind.FILTER_SELECTED
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    var box = modifier
        .alpha(if (enabled) 1f else 0.45f)
        .scale(if (pressed && enabled && onClick != null) 0.96f else 1f)
        .clip(shape)
        .background(
            when (kind) {
                ChipKind.SELECTED, ChipKind.FILTER_SELECTED ->
                    colors.primaryContainer
                ChipKind.ONLINE -> colors.primaryContainer
                ChipKind.AMBER -> CSploitTokens.AmberContainer
                ChipKind.FILTER, ChipKind.NEUTRAL ->
                    colors.surfaceContainerHigh
            }
        )
        .border(
            1.dp,
            if (selected || kind == ChipKind.ONLINE) colors.primary
            else colors.outlineVariant,
            shape
        )
    if (onClick != null)
        box = box.clickable(
            interactionSource = interaction, indication = null,
            enabled = enabled, role = Role.Button
        ) { onClick() }
    Row(
        modifier = box.padding(horizontal = 14.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (iconRes != 0) {
            Image(
                painter = painterResource(iconRes),
                contentDescription = null,
                modifier = Modifier.size(16.dp),
                contentScale = ContentScale.Fit
            )
            Spacer(Modifier.width(6.dp))
        }
        Text(
            text = text,
            color = when (kind) {
                ChipKind.SELECTED, ChipKind.FILTER_SELECTED ->
                    colors.onPrimaryContainer
                ChipKind.ONLINE -> colors.onPrimaryContainer
                ChipKind.AMBER -> WarningAmber
                ChipKind.FILTER, ChipKind.NEUTRAL ->
                    colors.onSurfaceVariant
            },
            fontSize = 13.sp,
            fontWeight = if (selected || kind == ChipKind.ONLINE)
                FontWeight.Bold else FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Buscador píldora del rediseño: superficie tonal alta,
 * icono en círculo de contenedor y filtro como botón tonal
 * separado a la derecha (o dentro, según la pantalla).
 */
@Composable
fun CSploitSearchBar(
    value: String,
    onValueChange: (String) -> Unit,
    hint: String,
    modifier: Modifier = Modifier,
    searchIconRes: Int = R.drawable.ic_ui_search,
    filterIconRes: Int = 0,
    filterContentDescriptionRes: Int = 0,
    onFilter: (() -> Unit)? = null,
    isError: Boolean = false
) {
    val colors = MaterialTheme.colorScheme
    val pill = RoundedCornerShape(CSploitTokens.RadiusChip)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(56.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            modifier = Modifier
                .weight(1f)
                .height(56.dp)
                .shadow(7.dp, pill, clip = false)
                .clip(pill)
                .background(CSploitTokens.controlBrush())
                .border(
                    1.5.dp,
                    if (isError) Brush.horizontalGradient(
                        listOf(
                            MaterialTheme.colorScheme.error,
                            MaterialTheme.colorScheme.error
                        )
                    ) else CSploitTokens.reliefBorderBrush(),
                    pill
                )
                .padding(start = 8.dp, end = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(CircleShape)
                    .background(colors.primaryContainer),
                contentAlignment = Alignment.Center
            ) {
                Image(
                    painter = painterResource(searchIconRes),
                    contentDescription = hint,
                    modifier = Modifier.size(18.dp),
                    contentScale = ContentScale.Fit
                )
            }
            Spacer(Modifier.width(12.dp))
            Box(modifier = Modifier.weight(1f)) {
                if (value.isEmpty())
                    Text(
                        text = hint,
                        color = colors.onSurfaceVariant,
                        fontSize = 15.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                BasicTextField(
                    value = value,
                    onValueChange = onValueChange,
                    singleLine = true,
                    textStyle = androidx.compose.ui.text.TextStyle(
                        color = colors.onSurface,
                        fontSize = 15.sp
                    ),
                    cursorBrush = SolidColor(colors.primary),
                    keyboardOptions = KeyboardOptions(
                        imeAction = ImeAction.Search
                    ),
                    modifier = Modifier.fillMaxWidth()
                )
            }
            if (onFilter != null && filterIconRes != 0 &&
                filterContentDescriptionRes == 0
            ) {
                // Filtro dentro del buscador (Dispositivos).
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(CircleShape)
                        .background(colors.surfaceContainerHighest)
                        .clickable(role = Role.Button) { onFilter() },
                    contentAlignment = Alignment.Center
                ) {
                    Image(
                        painter = painterResource(filterIconRes),
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                        contentScale = ContentScale.Fit
                    )
                }
            }
        }
        if (onFilter != null && filterIconRes != 0 &&
            filterContentDescriptionRes != 0
        ) {
            // Filtro como botón circular aparte (Red).
            Spacer(Modifier.width(10.dp))
            Box(
                modifier = Modifier
                    .size(56.dp)
                    .clip(CircleShape)
                    .background(colors.surfaceContainerHigh)
                    .border(1.dp, colors.outlineVariant, CircleShape)
                    .clickable(role = Role.Button) { onFilter() },
                contentAlignment = Alignment.Center
            ) {
                Image(
                    painter = painterResource(filterIconRes),
                    contentDescription =
                        stringResource(filterContentDescriptionRes),
                    modifier = Modifier.size(21.dp),
                    contentScale = ContentScale.Fit
                )
            }
        }
    }
}

/** Botón circular tonal de cabecera (acciones de pantalla). */
@Composable
fun CSploitCircleButton(
    iconRes: Int,
    contentDescriptionRes: Int,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = MaterialTheme.colorScheme
    Box(
        modifier = modifier
            .size(42.dp)
            .shadow(7.dp, CircleShape, clip = false)
            .clip(CircleShape)
            .background(CSploitTokens.controlBrush())
            .border(1.5.dp, CSploitTokens.reliefBorderBrush(), CircleShape)
            .clickable(role = Role.Button) { onClick() },
        contentAlignment = Alignment.Center
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = stringResource(contentDescriptionRes),
            modifier = Modifier.size(19.dp),
            contentScale = ContentScale.Fit
        )
    }
}

/** Botón primario sólido (verde atenuado, texto oscuro). */
@Composable
fun CSploitPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    iconRes: Int = 0,
    enabled: Boolean = true,
    loading: Boolean = false
) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(CSploitTokens.RadiusControl)
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    Row(
        modifier = modifier
            .height(56.dp)
            .alpha(if (enabled && !loading) 1f else 0.55f)
            .scale(if (pressed && enabled && !loading) 0.98f else 1f)
            .shadow(12.dp, shape, clip = false)
            .clip(shape)
            .background(CSploitTokens.accentBrush())
            .border(1.dp, CSploitTokens.Phosphor.copy(alpha = 0.7f), shape)
            .clickable(
                interactionSource = interaction, indication = null,
                enabled = enabled && !loading, role = Role.Button
            ) { onClick() }
            .padding(horizontal = 20.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center
    ) {
        if (loading) {
            CircularProgressIndicator(
                modifier = Modifier.size(19.dp),
                color = colors.onPrimary, strokeWidth = 2.5.dp
            )
            Spacer(Modifier.width(8.dp))
        } else if (iconRes != 0) {
            Image(
                painter = painterResource(iconRes),
                contentDescription = null,
                modifier = Modifier.size(19.dp),
                contentScale = ContentScale.Fit
            )
            Spacer(Modifier.width(8.dp))
        }
        Text(
            text = text,
            color = colors.onPrimary,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/** Botón secundario tonal con contorno. */
@Composable
fun CSploitOutlineButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    iconRes: Int = 0,
    enabled: Boolean = true
) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(CSploitTokens.RadiusControl)
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    Row(
        modifier = modifier
            .height(56.dp)
            .alpha(if (enabled) 1f else 0.5f)
            .scale(if (pressed && enabled) 0.98f else 1f)
            .shadow(7.dp, shape, clip = false)
            .clip(shape)
            .background(CSploitTokens.controlBrush())
            .border(1.5.dp, CSploitTokens.reliefBorderBrush(), shape)
            .clickable(
                interactionSource = interaction, indication = null,
                enabled = enabled, role = Role.Button
            ) { onClick() }
            .padding(horizontal = 20.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center
    ) {
        if (iconRes != 0) {
            Image(
                painter = painterResource(iconRes),
                contentDescription = null,
                modifier = Modifier.size(19.dp),
                contentScale = ContentScale.Fit
            )
            Spacer(Modifier.width(8.dp))
        }
        Text(
            text = text,
            color = colors.onSurface,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

enum class DeviceIconKind { GREEN, BLUE, PURPLE, ORANGE }

/**
 * Glifo en contenedor tonal redondeado por tipo de
 * dispositivo: verde red/router, cian equipo, violeta
 * móvil/remoto, ámbar TV. Sin degradados.
 */
@Composable
fun CSploitDeviceIcon(
    iconRes: Int,
    kind: DeviceIconKind,
    modifier: Modifier = Modifier,
    size: Dp = 46.dp,
    iconPadding: Dp = 10.dp,
    alpha: Float = 1f,
    contentDescriptionRes: Int = 0
) {
    val colors = MaterialTheme.colorScheme
    val container = when (kind) {
        DeviceIconKind.ORANGE -> CSploitTokens.AmberContainer
        DeviceIconKind.PURPLE -> colors.tertiaryContainer
        DeviceIconKind.BLUE -> colors.secondaryContainer
        DeviceIconKind.GREEN -> colors.primaryContainer
    }
    val iconShape = if (CSploitDesign.current ==
        CSploitDesign.OPTION_3
    ) CircleShape else RoundedCornerShape(15.dp)
    val compactSize = size * 0.84f
    val compactPadding = iconPadding * 0.78f
    val transition = rememberInfiniteTransition(label = "iconPulse")
    val pulse by transition.animateFloat(
        initialValue = 1f, targetValue = 1.035f,
        animationSpec = infiniteRepeatable(
            tween(1600), RepeatMode.Reverse
        ), label = "iconScale"
    )
    Box(
        modifier = modifier
            .size(compactSize)
            .scale(pulse)
            .alpha(alpha)
            .shadow(8.dp, iconShape, clip = false)
            .clip(iconShape)
            .background(
                Brush.verticalGradient(
                    listOf(
                        container.copy(alpha = 1f),
                        container.copy(alpha = 0.55f)
                    )
                )
            )
            .border(
                1.5.dp, CSploitTokens.reliefBorderBrush(), iconShape
            )
            .padding(compactPadding),
        contentAlignment = Alignment.Center
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = if (contentDescriptionRes != 0)
                stringResource(contentDescriptionRes) else null,
            modifier = Modifier.size(compactSize - compactPadding * 2),
            contentScale = ContentScale.Fit
        )
    }
}

/** Separador fino outlineVariant del rediseño. */
@Composable
fun CSploitDivider(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(MaterialTheme.colorScheme.outlineVariant)
    )
}

/**
 * Gráfica de actividad de 7 días: rejilla outlineVariant,
 * área primaria translúcida y línea/puntos primarios con
 * los conteos reales.
 */
@Composable
fun CSploitActivityChart(values: IntArray, modifier: Modifier = Modifier) {
    val colors = MaterialTheme.colorScheme
    val outline = colors.outlineVariant
    val lineColor = colors.primary
    Canvas(modifier = modifier.fillMaxWidth().height(72.dp)) {
        val padLeft = 4.dp.toPx()
        val padRight = 4.dp.toPx()
        val padTop = 8.dp.toPx()
        val padBottom = 6.dp.toPx()
        val width = size.width - padLeft - padRight
        val height = size.height - padTop - padBottom
        if (width <= 0 || height <= 0) return@Canvas
        val baseline = padTop + height
        for (i in 0..3) {
            val y = padTop + height * i / 3f
            drawLine(
                outline, Offset(padLeft, y),
                Offset(padLeft + width, y), strokeWidth = 1.dp.toPx()
            )
        }
        if (values.isEmpty() || values.all { it <= 0 }) return@Canvas
        var max = 1
        for (value in values) max = maxOf(max, value)
        val stepX = if (values.size > 1)
            width / (values.size - 1) else width
        val line = Path()
        val area = Path()
        for (i in values.indices) {
            val x = padLeft + stepX * i
            val y = baseline - height * values[i] / max.toFloat()
            if (i == 0) {
                line.moveTo(x, y)
                area.moveTo(x, baseline)
                area.lineTo(x, y)
            } else {
                line.lineTo(x, y)
                area.lineTo(x, y)
            }
        }
        area.lineTo(padLeft + stepX * (values.size - 1), baseline)
        area.close()
        drawPath(area, lineColor.copy(alpha = 0.16f))
        drawPath(
            line, lineColor,
            style = Stroke(width = 2.5.dp.toPx(), cap = StrokeCap.Round)
        )
        for (i in values.indices) {
            if (values[i] <= 0) continue
            val x = padLeft + stepX * i
            val y = baseline - height * values[i] / max.toFloat()
            drawCircle(lineColor, radius = 3.dp.toPx(), center = Offset(x, y))
        }
    }
}


enum class CSploitStateKind { EMPTY, LOADING, ERROR }

/**
 * Panel de estado del motor único: vacío / cargando / error,
 * con la misma tarjeta con relieve y degradado opción 3.
 * La acción (si la hay) es siempre real, nunca decorativa.
 */
@Composable
fun CSploitStatePanel(
    kind: CSploitStateKind,
    title: String,
    message: String = "",
    actionText: String? = null,
    onAction: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val colors = MaterialTheme.colorScheme
    CSploitCard(modifier = modifier.fillMaxWidth(), contentPadding = 22.dp) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            when (kind) {
                CSploitStateKind.LOADING -> CircularProgressIndicator(
                    modifier = Modifier.size(44.dp),
                    color = CSploitTokens.Phosphor, strokeWidth = 4.dp
                )
                CSploitStateKind.ERROR -> Image(
                    painter = painterResource(R.drawable.ic_hex_warning),
                    contentDescription = title,
                    modifier = Modifier.size(52.dp),
                    contentScale = ContentScale.Fit
                )
                CSploitStateKind.EMPTY -> Image(
                    painter = painterResource(R.drawable.ic_hex_radar),
                    contentDescription = title,
                    modifier = Modifier.size(56.dp).alpha(0.75f),
                    contentScale = ContentScale.Fit
                )
            }
            Spacer(Modifier.height(12.dp))
            Text(
                text = title,
                color = if (kind == CSploitStateKind.ERROR)
                    colors.error else colors.onSurface,
                fontSize = 16.sp, fontWeight = FontWeight.Bold
            )
            if (message.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = message,
                    color = colors.onSurfaceVariant, fontSize = 13.sp
                )
            }
            if (actionText != null && onAction != null) {
                Spacer(Modifier.height(14.dp))
                CSploitPrimaryButton(text = actionText, onClick = onAction)
            }
        }
    }
}
