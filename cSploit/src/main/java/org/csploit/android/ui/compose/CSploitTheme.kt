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
import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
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
/**
 * Manifiesto de diseño por tema (Ajustes > Temas > Diseños):
 *  1 = riel lateral cian→violeta (baf10242)
 *  2 = muelle inferior azul/cian/violeta (46a7553e)
 *  3 = muelle inferior magenta→naranja (73952acf, principal)
 * Un solo motor de componentes consume estos tokens; al
 * cambiar el diseño cambian colores, degradados, relieve,
 * radios y navegación de toda la app. Icono/nombre aprobados
 * intactos (PhosphorBrand fijo).
 */
object CSploitDesign {
    const val PREFS = "THEME"
    const val KEY = "design"
    const val OPTION_1 = 1
    const val OPTION_2 = 2
    const val OPTION_3 = 3

    var current by mutableIntStateOf(OPTION_3)
        private set

    fun load(context: Context): Int {
        val value = context.getSharedPreferences(PREFS, 0)
            .getInt(KEY, OPTION_3)
        current = if (value in 1..3) value else OPTION_3
        return current
    }

    fun save(context: Context, design: Int) {
        val value = if (design in 1..3) design else OPTION_3
        context.getSharedPreferences(PREFS, 0).edit()
            .putInt(KEY, value).apply()
        current = value
    }

    /** true si la navegación es riel lateral (opción 1). */
    val sideRail: Boolean get() = current == OPTION_1
}

private class Palette(
    val background: Color, val surface: Color, val low: Color,
    val high: Color, val highest: Color, val variant: Color,
    val primary: Color, val secondary: Color, val tertiary: Color,
    val primaryContainer: Color, val secondaryContainer: Color,
    val tertiaryContainer: Color, val outline: Color,
    val outlineVariant: Color, val heroA: Color, val heroB: Color,
    val tintA: Color, val radiusCard: Dp
)

private val Palette1 = Palette(
    background = Color(0xFF050A1E), surface = Color(0xFF0B1430),
    low = Color(0xFF081026), high = Color(0xFF14204A),
    highest = Color(0xFF1C2C63), variant = Color(0xFF16224D),
    primary = Color(0xFF22D3EE), secondary = Color(0xFF8B5CF6),
    tertiary = Color(0xFF38BDF8),
    primaryContainer = Color(0xFF123A5C),
    secondaryContainer = Color(0xFF2A1A5C),
    tertiaryContainer = Color(0xFF12324A),
    outline = Color(0xFF4A6AA8), outlineVariant = Color(0xFF24366B),
    heroA = Color(0xFF0E3A5C), heroB = Color(0xFF2A1A6B),
    tintA = Color(0xFF10294D), radiusCard = 24.dp
)
private val Palette2 = Palette(
    background = Color(0xFF040818), surface = Color(0xFF0A1230),
    low = Color(0xFF070E28), high = Color(0xFF131E4D),
    highest = Color(0xFF1B2A66), variant = Color(0xFF152052),
    primary = Color(0xFF38BDF8), secondary = Color(0xFF8B5CF6),
    tertiary = Color(0xFF22D3EE),
    primaryContainer = Color(0xFF12365C),
    secondaryContainer = Color(0xFF2A1A5C),
    tertiaryContainer = Color(0xFF0E3A4A),
    outline = Color(0xFF4A6AA8), outlineVariant = Color(0xFF22336B),
    heroA = Color(0xFF0E2E6B), heroB = Color(0xFF341A7A),
    tintA = Color(0xFF0E2450), radiusCard = 22.dp
)
private val Palette3 = Palette(
    background = Color(0xFF060612), surface = Color(0xFF10101F),
    low = Color(0xFF0B0B18), high = Color(0xFF1E1932),
    highest = Color(0xFF2A2140), variant = Color(0xFF1D1830),
    primary = Color(0xFFFF2D78), secondary = Color(0xFFFF8A1E),
    tertiary = Color(0xFFB04DFF),
    primaryContainer = Color(0xFF3D1030),
    secondaryContainer = Color(0xFF3D2208),
    tertiaryContainer = Color(0xFF2A1545),
    outline = Color(0xFF5A4A72), outlineVariant = Color(0xFF332A4A),
    heroA = Color(0xFF4A0E38), heroB = Color(0xFF331A08),
    tintA = Color(0xFF38102E), radiusCard = 20.dp
)

object CSploitTokens {
    private val palette: Palette
        get() = when (CSploitDesign.current) {
            CSploitDesign.OPTION_1 -> Palette1
            CSploitDesign.OPTION_2 -> Palette2
            else -> Palette3
        }

    val Background: Color get() = palette.background
    val Surface: Color get() = palette.surface
    val SurfaceVariant: Color get() = palette.variant
    val SurfaceElevated: Color get() = palette.high
    val SurfaceContainerLow: Color get() = palette.low
    val SurfaceContainer: Color get() = palette.surface
    val SurfaceContainerHigh: Color get() = palette.high
    val SurfaceContainerHighest: Color get() = palette.highest
    val CardTop: Color get() = palette.surface
    val CardMid: Color get() = palette.surface
    val CardBottom: Color get() = palette.low
    val CardGreenTop: Color get() = palette.tintA
    val CardBlueMid: Color get() = palette.low
    val CardVioletBottom: Color get() = palette.heroB
    val ChipBg: Color get() = palette.high
    val ConsoleBg: Color get() = palette.low

    val Phosphor: Color get() = palette.primary
    /** Verde exacto de la «c» aprobada: nunca cambia. */
    val PhosphorBrand = Color(0xFF35FF0A)
    val PhosphorSecondary: Color get() = palette.secondary
    val Cyan: Color get() = palette.secondary
    val Violet: Color get() = palette.tertiary
    val Magenta: Color get() = palette.primary
    val Amber = Color(0xFFFFB020)
    val Red = Color(0xFFF28B82)
    val Orange: Color get() = palette.secondary
    val OnAccent = Color(0xFFFFFFFF)

    val PrimaryContainer: Color get() = palette.primaryContainer
    val SecondaryContainer: Color get() = palette.secondaryContainer
    val TertiaryContainer: Color get() = palette.tertiaryContainer
    val MagentaContainer: Color get() = palette.primaryContainer
    val AmberContainer = Color(0xFF3D2208)
    val IconBg: Color get() = palette.primaryContainer
    val AmberDeep = Color(0xFF4A3A1C)
    val MagentaDeep: Color get() = palette.primaryContainer
    val MagentaDark: Color get() = palette.primaryContainer
    val BlueDeep: Color get() = palette.secondaryContainer

    val OnSurface = Color(0xFFF5F2FA)
    val Muted = Color(0xFFB8B2C8)
    val Hint = Color(0xFF8B84A3)
    val Outline: Color get() = palette.outline
    val OutlineVariant: Color get() = palette.outlineVariant
    val BorderGreen: Color get() = palette.outlineVariant
    val BorderDim: Color get() = palette.outlineVariant
    val GridDim: Color get() = palette.outlineVariant
    val GridMid: Color get() = palette.outline
    val GridSoft: Color get() = palette.outlineVariant

    val RadiusSmall = 10.dp
    val RadiusChip = 999.dp
    val RadiusControl = 16.dp
    val RadiusCard: Dp get() = palette.radiusCard
    val RadiusNavTop = 28.dp
    val ScreenPadding = 20.dp
    val SectionGap = 24.dp
    val ItemGap = 12.dp

    fun accentBrush(alpha: Float = 1f): Brush =
        Brush.horizontalGradient(
            listOf(
                Phosphor.copy(alpha = alpha),
                PhosphorSecondary.copy(alpha = alpha)
            )
        )

    fun accentDiagonalBrush(alpha: Float = 1f): Brush =
        Brush.linearGradient(
            listOf(
                Phosphor.copy(alpha = alpha),
                PhosphorSecondary.copy(alpha = alpha)
            )
        )

    fun cardBrush(): Brush = Brush.verticalGradient(
        listOf(SurfaceContainerHighest, SurfaceContainer, SurfaceContainerLow)
    )

    fun cardTintedBrush(): Brush = Brush.verticalGradient(
        listOf(palette.tintA, CardGreenTop, SurfaceContainerLow)
    )

    fun cardContainerBrush(): Brush = Brush.linearGradient(
        listOf(palette.heroA, PrimaryContainer, palette.heroB)
    )

    fun controlBrush(): Brush = Brush.verticalGradient(
        listOf(SurfaceContainerHighest, SurfaceContainerHigh)
    )

    fun reliefBorderBrush(): Brush = Brush.linearGradient(
        listOf(
            Phosphor.copy(alpha = 0.85f),
            OutlineVariant,
            PhosphorSecondary.copy(alpha = 0.75f)
        )
    )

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
    elevation: Dp = 9.dp,
    borderBrush: Brush = CSploitTokens.reliefBorderBrush()
): Modifier = this
    // Relieve real: sombra proyectada amplia + degradado
    // cenital en la superficie + borde degradado luminoso
    // arriba y oscuro abajo (efecto bisel).
    .shadow(
        elevation, shape, clip = false,
        ambientColor = Color.Black,
        spotColor = CSploitTokens.Phosphor.copy(alpha = 0.55f)
    )
    .clip(shape)
    .background(brush, shape)
    .border(1.5.dp, borderBrush, shape)

private fun darkColors() = darkColorScheme(
    primary = CSploitTokens.Phosphor,
    onPrimary = CSploitTokens.OnAccent,
    primaryContainer = CSploitTokens.PrimaryContainer,
    onPrimaryContainer = Color(0xFFF5F2FA),
    secondary = CSploitTokens.Cyan,
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = CSploitTokens.SecondaryContainer,
    onSecondaryContainer = Color(0xFFF5F2FA),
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
    surfaceContainerLowest = Color(0xFF04040C),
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
    // Diseño persistido (Ajustes > Temas > Diseños): se lee
    // en cada actividad y el estado global reaplica en vivo.
    CSploitDesign.load(LocalContext.current)
    @Suppress("UNUSED_EXPRESSION") CSploitDesign.current
    MaterialTheme(
        colorScheme = if (dark) darkColors() else LightColors,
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
