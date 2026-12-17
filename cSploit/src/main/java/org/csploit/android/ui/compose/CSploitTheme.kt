package org.csploit.android.ui.compose

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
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
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.csploit.android.R

/**
 * Tokens visuales unicos de la clonacion v4.
 *
 * Una sola fuente de verdad para tema, tarjetas, plugins y
 * ajustes: fondo #05070F, superficies azuladas, degradado de
 * acento verde #39FF6A -> cian #22D3EE -> violeta #A78BFA y
 * magenta/ambar semanticos. PluginColors y los Cfg* de ajustes
 * aliasan estos tokens; no definen colores propios. Radios
 * coherentes en toda la interfaz: 8 / 12 / 14 / 18 / 24 dp.
 * Icono y nombre aprobados no se tocan (PhosphorBrand es el
 * verde exacto ya aprobado de la "c", fuera del degradado).
 */
object CSploitTokens {
    // Fondo y superficies
    val Background = Color(0xFF05070F)
    val Surface = Color(0xFF0B1220)
    val SurfaceVariant = Color(0xFF14213A)
    val SurfaceElevated = Color(0xFF101E33)
    val CardTop = SurfaceElevated
    val CardMid = Surface
    val CardBottom = Color(0xFF120E2A)
    val CardGreenTop = Color(0xFF0A1F16)
    val CardBlueMid = Color(0xFF0B1B33)
    val CardVioletBottom = Color(0xFF1B1035)
    val ChipBg = CardBlueMid
    val ConsoleBg = Background

    // Acentos del degradado v4 y semanticos
    val Phosphor = Color(0xFF39FF6A)
    val PhosphorBrand = Color(0xFF35FF0A)
    val PhosphorSecondary = Color(0xFF22C55E)
    val Cyan = Color(0xFF22D3EE)
    val Violet = Color(0xFFA78BFA)
    val Magenta = Color(0xFFF472B6)
    val Amber = Color(0xFFFFB020)
    val Red = Color(0xFFFF3B30)
    val Orange = Color(0xFFFF6B35)
    val OnAccent = Color(0xFF031507)

    // Contenedores tenidos por acento
    val PrimaryContainer = Color(0xFF0B3316)
    val SecondaryContainer = Color(0xFF083344)
    val TertiaryContainer = Color(0xFF2E1065)
    val MagentaContainer = Color(0xFF4A1030)
    val AmberContainer = Color(0xFF3A2A08)
    val IconBg = PrimaryContainer
    val AmberDeep = Color(0xFF6E4210)
    val MagentaDeep = Color(0xFF7A1030)
    val MagentaDark = Color(0xFF6D1039)
    val BlueDeep = Color(0xFF1E3A8A)

    // Texto y bordes
    val OnSurface = Color(0xFFF2F7FF)
    val Muted = Color(0xFFC3D4EE)
    val Hint = Color(0xFF8AA3C7)
    val Outline = Color(0xFF2E5E8C)
    val BorderGreen = Color(0xFF1E7A35)
    val BorderDim = Color(0xFF14532D)
    val GridDim = Color(0xFF12351C)
    val GridMid = Color(0xFF2F6B3E)
    val GridSoft = Color(0xFF365B40)

    // Radios coherentes: pequeno / chip / control / tarjeta / barra
    val RadiusSmall = 8.dp
    val RadiusChip = 12.dp
    val RadiusControl = 14.dp
    val RadiusCard = 18.dp
    val RadiusNavTop = 24.dp

    /** Degradado de acento v4: verde -> cian -> violeta. */
    fun accentBrush(alpha: Float = 1f): Brush =
        Brush.horizontalGradient(
            listOf(
                Phosphor.copy(alpha = alpha),
                Cyan.copy(alpha = alpha),
                Violet.copy(alpha = alpha)
            )
        )

    /** Degradado diagonal de acento (boton central, iconos). */
    fun accentDiagonalBrush(alpha: Float = 1f): Brush =
        Brush.linearGradient(
            listOf(
                Phosphor.copy(alpha = alpha),
                Cyan.copy(alpha = alpha),
                Violet.copy(alpha = alpha)
            )
        )

    /** Superficie de tarjeta: elevada -> superficie -> violeta. */
    fun cardBrush(): Brush = Brush.linearGradient(
        listOf(CardTop, CardMid, CardBottom)
    )

    /** Tarjeta tenida por acentos (verde -> azul -> violeta). */
    fun cardTintedBrush(): Brush = Brush.linearGradient(
        listOf(CardGreenTop, CardBlueMid, CardVioletBottom)
    )

    /** Tarjeta de contenedores primary -> secondary -> tertiary. */
    fun cardContainerBrush(): Brush = Brush.linearGradient(
        listOf(PrimaryContainer, SecondaryContainer, TertiaryContainer)
    )

    /** Superficie de control: variante -> superficie. */
    fun controlBrush(): Brush = Brush.linearGradient(
        listOf(SurfaceVariant, Surface)
    )

    /**
     * Relieve interior: luz cenital arriba y sombra abajo,
     * pintado sobre el degradado y bajo el contenido.
     */
    fun highlightBrush(): Brush = Brush.verticalGradient(
        colorStops = arrayOf(
            0f to Color.White.copy(alpha = 0.16f),
            0.18f to Color.White.copy(alpha = 0.04f),
            0.45f to Color.Transparent,
            1f to Color.Black.copy(alpha = 0.22f)
        )
    )
}

/**
 * Relieve real compartido: sombra coloreada + degradado de
 * superficie + highlight cenital/sombra inferior + borde
 * multicolor verde -> cian -> violeta, todo con el mismo radio.
 * Solo presentacion: no cambia datos, acciones ni tamanos.
 */
fun Modifier.csploitRelief(
    shape: Shape = RoundedCornerShape(CSploitTokens.RadiusCard),
    brush: Brush = CSploitTokens.cardBrush(),
    elevation: Dp = 10.dp,
    borderBrush: Brush = CSploitTokens.accentBrush()
): Modifier = this
    .shadow(
        elevation, shape, clip = false,
        ambientColor = CSploitTokens.Cyan,
        spotColor = CSploitTokens.Phosphor
    )
    .clip(shape)
    .background(brush, shape)
    .background(CSploitTokens.highlightBrush(), shape)
    .border(1.dp, borderBrush, shape)

private val DarkColors = darkColorScheme(
    primary = CSploitTokens.Phosphor,
    onPrimary = CSploitTokens.OnAccent,
    primaryContainer = CSploitTokens.PrimaryContainer,
    onPrimaryContainer = Color(0xFFB9FFC9),
    secondary = CSploitTokens.Cyan,
    onSecondary = Color(0xFF03202B),
    secondaryContainer = CSploitTokens.SecondaryContainer,
    onSecondaryContainer = Color(0xFFCFFAFE),
    tertiary = CSploitTokens.Violet,
    onTertiary = Color(0xFF1E1033),
    tertiaryContainer = CSploitTokens.TertiaryContainer,
    onTertiaryContainer = Color(0xFFEDE9FE),
    background = CSploitTokens.Background,
    onBackground = CSploitTokens.OnSurface,
    surface = CSploitTokens.Surface,
    onSurface = CSploitTokens.OnSurface,
    surfaceVariant = CSploitTokens.SurfaceVariant,
    onSurfaceVariant = CSploitTokens.Muted,
    outline = CSploitTokens.Outline,
    error = Color(0xFFFF8A80)
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF047857),
    onPrimary = Color.White,
    background = Color(0xFFF2F7F5),
    onBackground = Color(0xFF10201C),
    surface = Color.White,
    onSurface = Color(0xFF10201C),
    surfaceVariant = Color(0xFFE2EFEA),
    onSurfaceVariant = Color(0xFF4A625C),
    outline = Color(0xFFB9CFC8),
    error = Color(0xFFB3261E)
)

/** Tema Compose con los tokens v4 (fondo #05070F, acento tricolor). */
@Composable
fun CSploitTheme(dark: Boolean = true, content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (dark) DarkColors else LightColors,
        typography = Typography(),
        shapes = Shapes(
            extraSmall = RoundedCornerShape(CSploitTokens.RadiusSmall),
            small = RoundedCornerShape(CSploitTokens.RadiusChip),
            medium = RoundedCornerShape(CSploitTokens.RadiusControl),
            large = RoundedCornerShape(CSploitTokens.RadiusCard),
            extraLarge = RoundedCornerShape(CSploitTokens.RadiusNavTop)
        ),
        content = content
    )
}

/** Icono y nombre aprobados, completos y sin recorte (145x40dp). */
@Composable
fun CSploitBrandHeader(modifier: Modifier = Modifier) {
    Image(
        painter = painterResource(R.drawable.ic_csploit_lockup),
        contentDescription = stringResource(R.string.app_name),
        modifier = modifier.width(145.dp).height(40.dp),
        contentScale = ContentScale.Fit
    )
}
