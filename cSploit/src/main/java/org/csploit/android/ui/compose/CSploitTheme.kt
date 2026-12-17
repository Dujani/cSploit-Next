package org.csploit.android.ui.compose

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.ui.text.TextStyle
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R

/**
 * Rediseño desde cero (Material 3 oscuro, sobrio).
 *
 * Sustituye el lenguaje anterior (degradados neón verde→cian→
 * violeta en cada tarjeta, borde tricolor y relieve con luz
 * cenital) por superficies tonales planas en escalera
 * (background < surfaceContainerLow < surfaceContainer <
 * surfaceContainerHigh), un acento principal verde atenuado,
 * cian y violeta solo como acentos semánticos puntuales
 * (información / tipo de dispositivo) y ámbar/magenta solo
 * para aviso. La jerarquía la dan el tamaño tipográfico, el
 * espaciado y la agrupación, no el brillo.
 *
 * Los nombres de token se conservan porque pantallas y
 * plugins los aliasan (PluginColors, Cfg*); cambian los
 * valores y la geometría: radios 10/999/16/24/28, tarjetas
 * planas con borde outlineVariant de 1dp y sombra neutra
 * mínima. El icono y el nombre aprobados no se tocan:
 * PhosphorBrand sigue siendo el verde exacto de la «c» y el
 * lockup se muestra completo, sin recorte y sin nada junto
 * a la marca (las cabeceras ponen las acciones en otra fila).
 */
object CSploitTokens {
    // Fondo y escalera tonal de superficies (neutro azulado)
    val Background = Color(0xFF0B0F14)
    val Surface = Color(0xFF131A22)
    val SurfaceVariant = Color(0xFF1E2833)
    val SurfaceElevated = Color(0xFF1A232E)
    val SurfaceContainerLow = Color(0xFF10161E)
    val SurfaceContainer = Surface
    val SurfaceContainerHigh = Color(0xFF1C2631)
    val SurfaceContainerHighest = Color(0xFF243140)
    val CardTop = SurfaceContainer
    val CardMid = SurfaceContainer
    val CardBottom = SurfaceContainerLow
    val CardGreenTop = Color(0xFF14231B)
    val CardBlueMid = Color(0xFF16222E)
    val CardVioletBottom = Color(0xFF1E1B2E)
    val ChipBg = SurfaceContainerHigh
    val ConsoleBg = Color(0xFF0D1219)

    // Acentos sobrios combinados: verde principal atenuado,
    // cian informativo, violeta de tipo, ámbar/magenta aviso.
    val Phosphor = Color(0xFF6FE08C)
    val PhosphorBrand = Color(0xFF35FF0A)
    val PhosphorSecondary = Color(0xFF4CAF72)
    val Cyan = Color(0xFF6FC7D9)
    val Violet = Color(0xFFB3A6E0)
    val Magenta = Color(0xFFE08AB4)
    val Amber = Color(0xFFE8B34B)
    val Red = Color(0xFFF28B82)
    val Orange = Color(0xFFE8A15C)
    val OnAccent = Color(0xFF0A1F10)

    // Contenedores tenidos por acento (tonal, sin neón)
    val PrimaryContainer = Color(0xFF1D3A28)
    val SecondaryContainer = Color(0xFF1B3442)
    val TertiaryContainer = Color(0xFF2C2748)
    val MagentaContainer = Color(0xFF3E2433)
    val AmberContainer = Color(0xFF3D3016)
    val IconBg = PrimaryContainer
    val AmberDeep = Color(0xFF4A3A1C)
    val MagentaDeep = Color(0xFF4A2A3C)
    val MagentaDark = Color(0xFF3E2433)
    val BlueDeep = Color(0xFF22364A)

    // Texto y bordes
    val OnSurface = Color(0xFFE6EDF3)
    val Muted = Color(0xFFB4C2CF)
    val Hint = Color(0xFF8496A6)
    val Outline = Color(0xFF54687A)
    val OutlineVariant = Color(0xFF2A3642)
    val BorderGreen = Color(0xFF2E4A38)
    val BorderDim = OutlineVariant
    val GridDim = Color(0xFF1E2E26)
    val GridMid = Color(0xFF33523F)
    val GridSoft = Color(0xFF2A3E33)

    // Geometría: control pequeño / píldora / control /
    // tarjeta / navegación flotante.
    val RadiusSmall = 10.dp
    val RadiusChip = 999.dp
    val RadiusControl = 16.dp
    val RadiusCard = 24.dp
    val RadiusNavTop = 28.dp

    // Espaciado de pantalla y de sección (ritmo único).
    val ScreenPadding = 20.dp
    val SectionGap = 24.dp
    val ItemGap = 12.dp

    /**
     * Acento combinado sobrio: verde→cian atenuados. Se usa
     * solo en piezas protagonistas (botón central, progreso),
     * nunca como borde de cada tarjeta.
     */
    fun accentBrush(alpha: Float = 1f): Brush =
        Brush.horizontalGradient(
            listOf(
                Phosphor.copy(alpha = alpha),
                Cyan.copy(alpha = alpha)
            )
        )

    /** Variante diagonal del acento (botón central). */
    fun accentDiagonalBrush(alpha: Float = 1f): Brush =
        Brush.linearGradient(
            listOf(
                Phosphor.copy(alpha = alpha),
                Cyan.copy(alpha = alpha)
            )
        )

    /** Tarjeta plana: un solo tono, sin degradado. */
    fun cardBrush(): Brush = Brush.linearGradient(
        listOf(SurfaceContainer, SurfaceContainer)
    )

    /** Tarjeta destacada: tono verdoso muy leve. */
    fun cardTintedBrush(): Brush = Brush.linearGradient(
        listOf(CardGreenTop, CardGreenTop)
    )

    /** Tarjeta de contenedor principal (selección/hero). */
    fun cardContainerBrush(): Brush = Brush.linearGradient(
        listOf(PrimaryContainer, PrimaryContainer)
    )

    /** Superficie de control (buscador, campos, botones). */
    fun controlBrush(): Brush = Brush.linearGradient(
        listOf(SurfaceContainerHigh, SurfaceContainerHigh)
    )

    /**
     * Antes era luz cenital + sombra interior; el rediseño es
     * plano, así que devuelve transparente y las piezas que
     * aún lo pintan no cambian de aspecto.
     */
    fun highlightBrush(): Brush = Brush.verticalGradient(
        listOf(Color.Transparent, Color.Transparent)
    )
}

/**
 * Superficie compartida del rediseño: tono plano, borde
 * outlineVariant de 1dp y sombra neutra mínima. El parámetro
 * [borderBrush] se conserva por compatibilidad con las
 * llamadas existentes, pero ya no pinta bordes de colores:
 * el borde es siempre el outlineVariant sobrio. Solo
 * presentación: no cambia datos, acciones ni tamaños.
 */
fun Modifier.csploitRelief(
    shape: Shape = RoundedCornerShape(CSploitTokens.RadiusCard),
    brush: Brush = CSploitTokens.cardBrush(),
    elevation: Dp = 2.dp,
    borderBrush: Brush = CSploitTokens.accentBrush()
): Modifier = this
    .shadow(elevation.coerceAtMost(3.dp), shape, clip = false)
    .clip(shape)
    .background(brush, shape)
    .border(1.dp, CSploitTokens.OutlineVariant, shape)

private val DarkColors = darkColorScheme(
    primary = CSploitTokens.Phosphor,
    onPrimary = CSploitTokens.OnAccent,
    primaryContainer = CSploitTokens.PrimaryContainer,
    onPrimaryContainer = Color(0xFFC9F2D4),
    secondary = CSploitTokens.Cyan,
    onSecondary = Color(0xFF0C242E),
    secondaryContainer = CSploitTokens.SecondaryContainer,
    onSecondaryContainer = Color(0xFFCDEBF3),
    tertiary = CSploitTokens.Violet,
    onTertiary = Color(0xFF241E42),
    tertiaryContainer = CSploitTokens.TertiaryContainer,
    onTertiaryContainer = Color(0xFFE3DEF7),
    background = CSploitTokens.Background,
    onBackground = CSploitTokens.OnSurface,
    surface = CSploitTokens.Surface,
    onSurface = CSploitTokens.OnSurface,
    surfaceVariant = CSploitTokens.SurfaceVariant,
    onSurfaceVariant = CSploitTokens.Muted,
    surfaceContainerLowest = Color(0xFF080C10),
    surfaceContainerLow = CSploitTokens.SurfaceContainerLow,
    surfaceContainer = CSploitTokens.SurfaceContainer,
    surfaceContainerHigh = CSploitTokens.SurfaceContainerHigh,
    surfaceContainerHighest = CSploitTokens.SurfaceContainerHighest,
    outline = CSploitTokens.Outline,
    outlineVariant = CSploitTokens.OutlineVariant,
    error = CSploitTokens.Red,
    onError = Color(0xFF3A100D),
    errorContainer = Color(0xFF4A2422),
    onErrorContainer = Color(0xFFF6D5D2)
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF1E7A46),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFC9F2D4),
    onPrimaryContainer = Color(0xFF0E3520),
    secondary = Color(0xFF1B6E82),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFCDEBF3),
    onSecondaryContainer = Color(0xFF0C2E38),
    tertiary = Color(0xFF5B4E9E),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFE3DEF7),
    onTertiaryContainer = Color(0xFF2A2154),
    background = Color(0xFFF4F7F9),
    onBackground = Color(0xFF141C24),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF141C24),
    surfaceVariant = Color(0xFFE2EAF0),
    onSurfaceVariant = Color(0xFF4C5D6B),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF0F4F7),
    surfaceContainer = Color(0xFFEAF0F4),
    surfaceContainerHigh = Color(0xFFE2EAF0),
    surfaceContainerHighest = Color(0xFFD8E2EA),
    outline = Color(0xFF7A8D9C),
    outlineVariant = Color(0xFFC4D2DC),
    error = Color(0xFFB3261E)
)

/**
 * Escala tipográfica del rediseño: títulos con tracking
 * cerrado, etiquetas de sección en mayúsculas con tracking
 * abierto (labelSmall) y cuerpo 15/13. Las pantallas que
 * fijan fontSize a mano conservan su tamaño; las que usan
 * MaterialTheme.typography heredan esta jerarquía.
 */
private val CSploitTypography = Typography(
    displaySmall = TextStyle(
        fontSize = 34.sp, lineHeight = 40.sp,
        fontWeight = FontWeight.Bold, letterSpacing = (-0.5).sp
    ),
    headlineMedium = TextStyle(
        fontSize = 28.sp, lineHeight = 34.sp,
        fontWeight = FontWeight.Bold, letterSpacing = (-0.4).sp
    ),
    headlineSmall = TextStyle(
        fontSize = 24.sp, lineHeight = 30.sp,
        fontWeight = FontWeight.Bold, letterSpacing = (-0.3).sp
    ),
    titleLarge = TextStyle(
        fontSize = 20.sp, lineHeight = 26.sp,
        fontWeight = FontWeight.Bold, letterSpacing = (-0.2).sp
    ),
    titleMedium = TextStyle(
        fontSize = 16.sp, lineHeight = 22.sp,
        fontWeight = FontWeight.SemiBold
    ),
    titleSmall = TextStyle(
        fontSize = 14.sp, lineHeight = 20.sp,
        fontWeight = FontWeight.SemiBold
    ),
    bodyLarge = TextStyle(fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontSize = 15.sp, lineHeight = 22.sp),
    bodySmall = TextStyle(fontSize = 13.sp, lineHeight = 19.sp),
    labelLarge = TextStyle(
        fontSize = 14.sp, lineHeight = 20.sp,
        fontWeight = FontWeight.SemiBold
    ),
    labelMedium = TextStyle(
        fontSize = 12.sp, lineHeight = 16.sp,
        fontWeight = FontWeight.SemiBold
    ),
    labelSmall = TextStyle(
        fontSize = 11.sp, lineHeight = 16.sp,
        fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp
    )
)

/** Tema Compose del rediseño: oscuro tonal por defecto. */
@Composable
fun CSploitTheme(dark: Boolean = true, content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (dark) DarkColors else LightColors,
        typography = CSploitTypography,
        shapes = Shapes(
            extraSmall = RoundedCornerShape(CSploitTokens.RadiusSmall),
            small = RoundedCornerShape(12.dp),
            medium = RoundedCornerShape(CSploitTokens.RadiusControl),
            large = RoundedCornerShape(CSploitTokens.RadiusCard),
            extraLarge = RoundedCornerShape(CSploitTokens.RadiusNavTop)
        ),
        content = content
    )
}

/**
 * Icono y nombre aprobados, completos y sin recorte
 * (160x44dp). Va solo en su fila: nada junto a la marca.
 */
@Composable
fun CSploitBrandHeader(modifier: Modifier = Modifier) {
    Image(
        painter = painterResource(R.drawable.ic_csploit_lockup),
        contentDescription = stringResource(R.string.app_name),
        modifier = modifier.width(160.dp).height(44.dp),
        contentScale = ContentScale.Fit
    )
}
