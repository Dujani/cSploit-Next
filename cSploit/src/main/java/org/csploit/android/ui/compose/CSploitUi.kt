package org.csploit.android.ui.compose

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R

/**
 * Piezas compartidas del diseño 03 (negro/verde fosforescente) en
 * Compose puro, equivalentes a los fondos bg_*_ui de los layouts:
 * tarjeta superficie con borde outline radio 18, tarjeta degradada
 * primaryContainer→secondaryContainer, chips píldora, buscador,
 * botones primario/degradado y contorno, e icono de dispositivo en
 * cuadrado redondeado de color por tipo. Sin XML ni AndroidView.
 */

val Phosphor = Color(0xFF39FF6A)
val PhosphorBrand = Color(0xFF35FF0A)
val PhosphorSecondary = Color(0xFF22C55E)
val WarningAmber = Color(0xFFFFB020)
val AccentCyan = Color(0xFF22D3EE)
val AccentViolet = Color(0xFFA78BFA)
val AccentMagenta = Color(0xFFF472B6)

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

/** Tarjeta diseño 03: superficie o degradada, borde outline, radio 18. */
@Composable
fun CSploitCard(
    modifier: Modifier = Modifier,
    gradient: Boolean = false,
    design04: Boolean = false,
    onClick: (() -> Unit)? = null,
    contentPadding: Dp = 14.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(18.dp)
    var box = modifier
        .shadow(10.dp, shape, clip = false,
            ambientColor = AccentCyan, spotColor = Phosphor)
        .clip(shape)
        .background(
            when {
                design04 -> Brush.linearGradient(
                    listOf(Color(0xFF0A1F16), Color(0xFF0B1B33), Color(0xFF1B1035))
                )
                gradient -> Brush.linearGradient(
                    listOf(colors.primaryContainer, colors.secondaryContainer,
                        colors.tertiaryContainer)
                )
                else -> Brush.linearGradient(
                    listOf(Color(0xFF101E33), colors.surface, Color(0xFF120E2A))
                )
            }
        )
        .border(
            1.dp,
            Brush.linearGradient(
                listOf(Phosphor, AccentCyan, AccentViolet)
            ),
            shape
        )
    if (onClick != null)
        box = box.clickable(role = Role.Button) { onClick() }
    Column(modifier = box.padding(contentPadding), content = content)
}

enum class ChipKind { SELECTED, NEUTRAL, ONLINE, AMBER, FILTER, FILTER_SELECTED }

/** Chip píldora diseño 03 (bg_chip_*_ui / bg_chip_filter_*_ui). */
@Composable
fun CSploitChip(
    text: String,
    kind: ChipKind,
    modifier: Modifier = Modifier,
    iconRes: Int = 0,
    onClick: (() -> Unit)? = null
) {
    val colors = MaterialTheme.colorScheme
    val radius = if (kind == ChipKind.FILTER ||
        kind == ChipKind.FILTER_SELECTED
    ) 10.dp else 12.dp
    val shape = RoundedCornerShape(radius)
    var box = modifier
        .shadow(5.dp, shape, clip = false, spotColor = AccentCyan)
        .clip(shape).background(
        when (kind) {
            ChipKind.SELECTED, ChipKind.FILTER_SELECTED ->
                Brush.horizontalGradient(listOf(Phosphor, AccentCyan))
            ChipKind.ONLINE -> Brush.horizontalGradient(
                listOf(Color(0xFF0B3316), Color(0xFF083344)))
            ChipKind.AMBER -> Brush.horizontalGradient(
                listOf(Color(0xFF3A2A08), Color(0xFF4A1030)))
            ChipKind.FILTER -> Brush.horizontalGradient(
                listOf(Color(0xFF0B1B33), Color(0xFF1B1035)))
            ChipKind.NEUTRAL -> Brush.horizontalGradient(
                listOf(colors.surfaceVariant, colors.surface))
        }
    )
    if (kind == ChipKind.NEUTRAL || kind == ChipKind.FILTER)
        box = box.border(
            1.dp,
            if (kind == ChipKind.FILTER) Color(0xFF1E7A35)
            else colors.outline,
            shape
        )
    if (onClick != null)
        box = box.clickable(role = Role.Button) { onClick() }
    Row(
        modifier = box.padding(horizontal = 12.dp, vertical = 7.dp),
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
                    Color(0xFF031507)
                ChipKind.ONLINE -> Phosphor
                ChipKind.AMBER -> WarningAmber
                ChipKind.FILTER -> Color.White
                ChipKind.NEUTRAL -> colors.onSurfaceVariant
            },
            fontSize = 13.sp,
            fontWeight = if (kind == ChipKind.SELECTED ||
                kind == ChipKind.FILTER_SELECTED
            ) FontWeight.Bold else FontWeight.Normal,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/** Buscador redondeado diseño 03 con icono y botón de filtro opcional. */
@Composable
fun CSploitSearchBar(
    value: String,
    onValueChange: (String) -> Unit,
    hint: String,
    modifier: Modifier = Modifier,
    searchIconRes: Int = R.drawable.ic_ui_search,
    filterIconRes: Int = 0,
    filterContentDescriptionRes: Int = 0,
    onFilter: (() -> Unit)? = null
) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(48.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            modifier = Modifier
                .weight(1f)
                .height(48.dp)
                .shadow(7.dp, RoundedCornerShape(16.dp), clip = false, spotColor = AccentCyan)
                .clip(RoundedCornerShape(16.dp))
                .background(Brush.horizontalGradient(listOf(colors.surfaceVariant, colors.surface)))
                .border(1.dp, Brush.horizontalGradient(listOf(Phosphor, AccentCyan)), RoundedCornerShape(16.dp))
                .padding(start = 14.dp, end = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Image(
                painter = painterResource(searchIconRes),
                contentDescription = hint,
                modifier = Modifier.size(24.dp),
                contentScale = ContentScale.Fit
            )
            Spacer(Modifier.width(10.dp))
            Box(modifier = Modifier.weight(1f)) {
                if (value.isEmpty())
                    Text(
                        text = hint,
                        color = colors.onSurfaceVariant,
                        fontSize = 15.sp,
                        maxLines = 1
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
                        .size(48.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(colors.surface)
                        .border(
                            1.dp, colors.outline,
                            RoundedCornerShape(12.dp)
                        )
                        .clickable(role = Role.Button) { onFilter() }
                        .padding(10.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Image(
                        painter = painterResource(filterIconRes),
                        contentDescription = null,
                        modifier = Modifier.size(20.dp),
                        contentScale = ContentScale.Fit
                    )
                }
            }
        }
        if (onFilter != null && filterIconRes != 0 &&
            filterContentDescriptionRes != 0
        ) {
            // Filtro como botón cuadrado aparte (Red).
            Spacer(Modifier.width(8.dp))
            Box(
                modifier = Modifier
                    .size(52.dp)
                    .clip(RoundedCornerShape(20.dp))
                    .background(colors.surface)
                    .border(1.dp, colors.outline, RoundedCornerShape(20.dp))
                    .clickable(role = Role.Button) { onFilter() }
                    .padding(14.dp),
                contentAlignment = Alignment.Center
            ) {
                Image(
                    painter = painterResource(filterIconRes),
                    contentDescription =
                        stringResource(filterContentDescriptionRes),
                    modifier = Modifier.size(24.dp),
                    contentScale = ContentScale.Fit
                )
            }
        }
    }
}

/** Botón circular de cabecera (bg_circle_ui). */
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
            .shadow(6.dp, CircleShape, clip = false, spotColor = AccentViolet)
            .clip(CircleShape)
            .background(Brush.linearGradient(
                listOf(colors.surfaceVariant, colors.tertiaryContainer)))
            .border(1.dp, Brush.linearGradient(
                listOf(AccentCyan, AccentViolet)), CircleShape)
            .clickable(role = Role.Button) { onClick() }
            .padding(8.dp),
        contentAlignment = Alignment.Center
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = stringResource(contentDescriptionRes),
            modifier = Modifier.size(24.dp),
            contentScale = ContentScale.Fit
        )
    }
}

/** Botón primario degradado fosforescente (bg_button_primary_ui). */
@Composable
fun CSploitPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    iconRes: Int = 0,
    enabled: Boolean = true
) {
    Row(
        modifier = modifier
            .height(46.dp)
            .alpha(if (enabled) 1f else 0.5f)
            .shadow(8.dp, RoundedCornerShape(14.dp), clip = false,
                spotColor = Phosphor)
            .clip(RoundedCornerShape(14.dp))
            .background(
                Brush.horizontalGradient(
                    listOf(Phosphor, AccentCyan, AccentViolet)
                )
            )
            .clickable(enabled = enabled, role = Role.Button) { onClick() }
            .padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement =
            androidx.compose.foundation.layout.Arrangement.Center
    ) {
        if (iconRes != 0) {
            Image(
                painter = painterResource(iconRes),
                contentDescription = null,
                modifier = Modifier.size(24.dp),
                contentScale = ContentScale.Fit
            )
            Spacer(Modifier.width(8.dp))
        }
        Text(
            text = text,
            color = Color(0xFF031507),
            fontSize = 16.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1
        )
    }
}

/** Botón contorno diseño 03 (bg_button_outline_ui). */
@Composable
fun CSploitOutlineButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    iconRes: Int = 0,
    enabled: Boolean = true
) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = modifier
            .height(46.dp)
            .alpha(if (enabled) 1f else 0.5f)
            .shadow(6.dp, RoundedCornerShape(14.dp), clip = false,
                spotColor = AccentCyan)
            .clip(RoundedCornerShape(14.dp))
            .background(Brush.horizontalGradient(
                listOf(colors.surfaceVariant, colors.surface)))
            .border(1.dp, Brush.horizontalGradient(
                listOf(AccentCyan, AccentViolet)), RoundedCornerShape(14.dp))
            .clickable(enabled = enabled, role = Role.Button) { onClick() }
            .padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement =
            androidx.compose.foundation.layout.Arrangement.Center
    ) {
        if (iconRes != 0) {
            Image(
                painter = painterResource(iconRes),
                contentDescription = null,
                modifier = Modifier.size(24.dp),
                contentScale = ContentScale.Fit
            )
            Spacer(Modifier.width(8.dp))
        }
        Text(
            text = text,
            color = AccentCyan,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1
        )
    }
}

enum class DeviceIconKind { GREEN, BLUE, PURPLE, ORANGE }

/** Glifo en cuadrado redondeado de color por tipo (bg_device_*_ui). */
@Composable
fun CSploitDeviceIcon(
    iconRes: Int,
    kind: DeviceIconKind,
    modifier: Modifier = Modifier,
    size: Dp = 60.dp,
    iconPadding: Dp = 14.dp,
    alpha: Float = 1f,
    contentDescriptionRes: Int = 0
) {
    val (start, end, stroke) = when (kind) {
        DeviceIconKind.ORANGE ->
            Triple(Color(0xFF6E4210), Color(0xFF7A1030), WarningAmber)
        DeviceIconKind.PURPLE ->
            Triple(Color(0xFF2E1065), Color(0xFF6D1039), AccentMagenta)
        DeviceIconKind.BLUE ->
            Triple(Color(0xFF083344), Color(0xFF1E3A8A), AccentCyan)
        DeviceIconKind.GREEN ->
            Triple(Color(0xFF0B3316), Color(0xFF083344), Phosphor)
    }
    Box(
        modifier = modifier
            .size(size)
            .alpha(alpha)
            .shadow(7.dp, RoundedCornerShape(14.dp), clip = false,
                spotColor = stroke)
            .clip(RoundedCornerShape(14.dp))
            .background(Brush.linearGradient(listOf(start, end)))
            .border(1.dp, stroke, RoundedCornerShape(14.dp))
            .padding(iconPadding),
        contentAlignment = Alignment.Center
    ) {
        Image(
            painter = painterResource(iconRes),
            contentDescription = if (contentDescriptionRes != 0)
                stringResource(contentDescriptionRes) else null,
            modifier = Modifier.size(size - iconPadding * 2),
            contentScale = ContentScale.Fit
        )
    }
}

/** Separador fino outline del diseño 03. */
@Composable
fun CSploitDivider(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(Brush.horizontalGradient(
                listOf(Phosphor, AccentCyan, AccentViolet)))
    )
}

/**
 * Gráfica de actividad de 7 días en Compose (equivalente a
 * ActivityChartView: rejilla outline, área secundaria translúcida,
 * línea y puntos fosforescentes con los conteos reales).
 */
@Composable
fun CSploitActivityChart(values: IntArray, modifier: Modifier = Modifier) {
    val outline = MaterialTheme.colorScheme.outline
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
        drawPath(area, PhosphorSecondary.copy(alpha = 46f / 255f))
        drawPath(
            line, Phosphor,
            style = Stroke(width = 2.5.dp.toPx(), cap = StrokeCap.Round)
        )
        for (i in values.indices) {
            if (values[i] <= 0) continue
            val x = padLeft + stepX * i
            val y = baseline - height * values[i] / max.toFloat()
            drawCircle(Phosphor, radius = 3.dp.toPx(), center = Offset(x, y))
        }
    }
}
