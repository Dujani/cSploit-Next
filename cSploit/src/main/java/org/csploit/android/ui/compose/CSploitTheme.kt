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

/**
 * Distribución por pantalla de cada diseño (reconstrucción
 * estructural, no solo color): columnas de la lista/
 * cuadrícula, orden de los bloques héroe/buscador/filtros y
 * orientación interna de la tarjeta. La consumen
 * Dispositivos (MainFragment), Red (WifiScannerFragment),
 * Herramientas (ActionFragment) y Ajustes (SettingsCompose/
 * SettingsUiActivity); ninguna pantalla inventa su propia
 * distribución. Solo presentación: mismos datos reales,
 * mismos toques y misma marca aprobada en los 23 diseños.
 *
 * Origen honesto (docs/DISTRIBUCION-PANTALLAS.md): diseños
 * 1-3 desde el forense de PRECISION-VISUAL.md; 4-13 desde
 * las láminas multipantalla del ZIP (DISENOS-10-
 * FUTURISTAS.md), donde no hay un marco único medible: su
 * distribución es reconstrucción coherente con navegación
 * (riel/muelle), radio y densidad medidos, no una medición
 * píxel a píxel de columnas. El diseño 3 (principal)
 * conserva exactamente la distribución que ya tenía cada
 * pantalla antes de este manifiesto.
 */
enum class LayoutBlock { HERO, SEARCH, FILTERS }

enum class CardOrientation {
    /** Icono a la izquierda, textos a la derecha. */
    HORIZONTAL_ICON_LEFT,

    /** Textos a la izquierda, icono a la derecha. */
    HORIZONTAL_ICON_RIGHT,

    /** Icono arriba, textos debajo (baldosa). */
    VERTICAL
}

/**
 * Distribución de una pantalla. [order] es una permutación
 * de héroe/buscador/filtros; en Ajustes va vacía porque esa
 * pantalla no tiene buscador ni filtros (no se inventan).
 */
data class ScreenLayout(
    val columns: Int,
    val order: List<LayoutBlock>,
    val orientation: CardOrientation
)

data class LayoutSpec(
    val design: Int,
    val devices: ScreenLayout,
    val network: ScreenLayout,
    val tools: ScreenLayout,
    val settings: ScreenLayout
) {
    val devicesColumns: Int get() = devices.columns
    val networkColumns: Int get() = network.columns
    val toolsColumns: Int get() = tools.columns
    val settingsColumns: Int get() = settings.columns
}

private val OrderHeroSearchFilters = listOf(
    LayoutBlock.HERO, LayoutBlock.SEARCH, LayoutBlock.FILTERS
)
private val OrderHeroFiltersSearch = listOf(
    LayoutBlock.HERO, LayoutBlock.FILTERS, LayoutBlock.SEARCH
)
private val OrderSearchHeroFilters = listOf(
    LayoutBlock.SEARCH, LayoutBlock.HERO, LayoutBlock.FILTERS
)
private val OrderSearchFiltersHero = listOf(
    LayoutBlock.SEARCH, LayoutBlock.FILTERS, LayoutBlock.HERO
)
private val OrderFiltersSearchHero = listOf(
    LayoutBlock.FILTERS, LayoutBlock.SEARCH, LayoutBlock.HERO
)

private fun screen(
    columns: Int,
    order: List<LayoutBlock>,
    orientation: CardOrientation
) = ScreenLayout(columns, order, orientation)

private fun settingsScreen(
    columns: Int,
    orientation: CardOrientation
) = ScreenLayout(columns, emptyList(), orientation)

/** Manifiesto de distribución de los 23 diseños. */
object CSploitLayouts {
    private val Left = CardOrientation.HORIZONTAL_ICON_LEFT
    private val Right = CardOrientation.HORIZONTAL_ICON_RIGHT
    private val Vertical = CardOrientation.VERTICAL
    private val HSF = OrderHeroSearchFilters
    private val HFS = OrderHeroFiltersSearch
    private val SHF = OrderSearchHeroFilters
    private val SFH = OrderSearchFiltersHero
    private val FSH = OrderFiltersSearchHero

    val all: List<LayoutSpec> = listOf(
        // 1: riel lateral; héroe con anillo a la derecha,
        // filas de dispositivo a ancho completo.
        LayoutSpec(
            1,
            screen(1, HSF, Right),
            screen(2, HSF, Vertical),
            screen(2, HSF, Vertical),
            settingsScreen(1, Left)
        ),
        // 2: muelle azul; filas icono izquierdo, tarjetas
        // de herramientas en baldosa vertical.
        LayoutSpec(
            2,
            screen(1, HSF, Left),
            screen(2, SFH, Vertical),
            screen(2, SFH, Vertical),
            settingsScreen(2, Vertical)
        ),
        // 3: principal magenta; distribución actual exacta
        // de cada pantalla (sin regresión visual).
        LayoutSpec(
            3,
            screen(1, HFS, Right),
            screen(2, HSF, Vertical),
            screen(2, SFH, Left),
            settingsScreen(1, Left)
        ),
        // 4: riel compacto; buscador primero y filas
        // horizontales a una columna por el ancho del riel.
        LayoutSpec(
            4,
            screen(1, SHF, Left),
            screen(1, SFH, Left),
            screen(1, HSF, Left),
            settingsScreen(1, Right)
        ),
        // 5: muelle, radio pequeño; baldosas verticales en
        // las tres listas y selector de diseños en 2 col.
        LayoutSpec(
            5,
            screen(2, SFH, Vertical),
            screen(2, HSF, Vertical),
            screen(2, SHF, Vertical),
            settingsScreen(2, Vertical)
        ),
        // 6: muelle; dispositivo fila, red/herramientas 2.
        LayoutSpec(
            6,
            screen(1, HSF, Left),
            screen(2, SHF, Vertical),
            screen(2, HFS, Left),
            settingsScreen(1, Left)
        ),
        // 7: muelle; dispositivos baldosa, red fila con
        // icono derecho y herramientas a una columna.
        LayoutSpec(
            7,
            screen(2, HFS, Vertical),
            screen(1, HSF, Right),
            screen(1, SFH, Right),
            settingsScreen(1, Right)
        ),
        // 8: riel muy compacto (margen 14, hueco 8): filas
        // de dispositivo y baldosas densas en red/tools.
        LayoutSpec(
            8,
            screen(1, SFH, Left),
            screen(2, SFH, Vertical),
            screen(2, SFH, Vertical),
            settingsScreen(1, Left)
        ),
        // 9: muelle amplio (hueco 14): filas con icono
        // derecho y baldosas en red/herramientas/ajustes.
        LayoutSpec(
            9,
            screen(1, HSF, Right),
            screen(2, HFS, Vertical),
            screen(2, HSF, Vertical),
            settingsScreen(2, Vertical)
        ),
        // 10: muelle; filtros primero en las tres listas.
        LayoutSpec(
            10,
            screen(2, FSH, Vertical),
            screen(2, FSH, Vertical),
            screen(2, FSH, Vertical),
            settingsScreen(1, Left)
        ),
        // 11: muelle amplio, radio 24; una columna con
        // icono derecho en todo (tarjeta ancha).
        LayoutSpec(
            11,
            screen(1, SHF, Right),
            screen(1, SHF, Right),
            screen(1, HSF, Right),
            settingsScreen(1, Right)
        ),
        // 12: riel; una columna icono izquierdo y filtros
        // antes que el héroe en red/herramientas.
        LayoutSpec(
            12,
            screen(1, HFS, Left),
            screen(1, FSH, Left),
            screen(1, FSH, Left),
            settingsScreen(1, Left)
        ),
        // 13: muelle con toque rosa; baldosas verticales.
        LayoutSpec(
            13,
            screen(2, HSF, Vertical),
            screen(2, HSF, Vertical),
            screen(2, SFH, Vertical),
            settingsScreen(2, Vertical)
        )        ,
        // 14: nuevo 1 del ZIP otros-10, tokens del
        // Ejemplo (radio tarjeta 14, chip 9, boton 12).
        LayoutSpec(
            14,
            screen(1, HSF, Right),
            screen(2, HSF, Vertical),
            screen(2, HSF, Vertical),
            settingsScreen(1, Left)
        )
        ,
        // 15: nuevo 2 del ZIP otros-10, tokens del
        // Ejemplo (radio tarjeta 14, chip 9, boton 12).
        LayoutSpec(
            15,
            screen(2, SHF, Vertical),
            screen(2, SFH, Vertical),
            screen(2, SFH, Vertical),
            settingsScreen(2, Vertical)
        )
        ,
        // 16: nuevo 3 del ZIP otros-10, tokens del
        // Ejemplo (radio tarjeta 14, chip 9, boton 12).
        LayoutSpec(
            16,
            screen(1, HSF, Left),
            screen(1, HSF, Right),
            screen(2, HFS, Left),
            settingsScreen(1, Left)
        )
        ,
        // 17: nuevo 4 del ZIP otros-10, tokens del
        // Ejemplo (radio tarjeta 14, chip 9, boton 12).
        LayoutSpec(
            17,
            screen(1, SFH, Left),
            screen(2, SFH, Vertical),
            screen(1, SFH, Right),
            settingsScreen(1, Right)
        )
        ,
        // 18: nuevo 5 del ZIP otros-10, tokens del
        // Ejemplo (radio tarjeta 14, chip 9, boton 12).
        LayoutSpec(
            18,
            screen(2, HFS, Vertical),
            screen(2, HSF, Vertical),
            screen(2, SHF, Vertical),
            settingsScreen(2, Vertical)
        )
        ,
        // 19: nuevo 6 del ZIP otros-10, tokens del
        // Ejemplo (radio tarjeta 14, chip 9, boton 12).
        LayoutSpec(
            19,
            screen(1, HSF, Right),
            screen(2, HFS, Vertical),
            screen(2, HSF, Left),
            settingsScreen(1, Left)
        )
        ,
        // 20: nuevo 7 del ZIP otros-10, tokens del
        // Ejemplo (radio tarjeta 14, chip 9, boton 12).
        LayoutSpec(
            20,
            screen(1, SHF, Right),
            screen(1, SHF, Right),
            screen(1, HSF, Right),
            settingsScreen(1, Right)
        )
        ,
        // 21: nuevo 8 del ZIP otros-10, tokens del
        // Ejemplo (radio tarjeta 14, chip 9, boton 12).
        LayoutSpec(
            21,
            screen(2, FSH, Vertical),
            screen(2, FSH, Vertical),
            screen(2, FSH, Vertical),
            settingsScreen(1, Left)
        )
        ,
        // 22: nuevo 9 del ZIP otros-10, tokens del
        // Ejemplo (radio tarjeta 14, chip 9, boton 12).
        LayoutSpec(
            22,
            screen(1, HFS, Left),
            screen(2, HSF, Vertical),
            screen(2, SFH, Vertical),
            settingsScreen(2, Vertical)
        )
        ,
        // 23: nuevo 10 del ZIP otros-10, tokens del
        // Ejemplo (radio tarjeta 14, chip 9, boton 12).
        LayoutSpec(
            23,
            screen(2, HSF, Vertical),
            screen(2, HSF, Vertical),
            screen(2, SFH, Vertical),
            settingsScreen(2, Vertical)
        )
    )

    fun forDesign(design: Int): LayoutSpec =
        all.firstOrNull { it.design == design } ?: all[2]
}

object CSploitDesign {
    const val PREFS = "THEME"
    const val KEY = "design"
    const val OPTION_1 = 1
    const val OPTION_2 = 2
    const val OPTION_3 = 3
    // Diseños futuristas 1-10 del ZIP (opciones 4-13).
    const val OPTION_4 = 4
    const val OPTION_5 = 5
    const val OPTION_6 = 6
    const val OPTION_7 = 7
    const val OPTION_8 = 8
    const val OPTION_9 = 9
    const val OPTION_10 = 10
    const val OPTION_11 = 11
    const val OPTION_12 = 12
    const val OPTION_13 = 13
    // Otros 10 del ZIP (opciones 14-23), patron Ejemplo.
    const val OPTION_14 = 14
    const val OPTION_15 = 15
    const val OPTION_16 = 16
    const val OPTION_17 = 17
    const val OPTION_18 = 18
    const val OPTION_19 = 19
    const val OPTION_20 = 20
    const val OPTION_21 = 21
    const val OPTION_22 = 22
    const val OPTION_23 = 23

    var current by mutableIntStateOf(OPTION_3)
        private set

    fun load(context: Context): Int {
        val value = context.getSharedPreferences(PREFS, 0)
            .getInt(KEY, OPTION_3)
        current = if (value in 1..23) value else OPTION_3
        return current
    }

    fun save(context: Context, design: Int) {
        val value = if (design in 1..23) design else OPTION_3
        context.getSharedPreferences(PREFS, 0).edit()
            .putInt(KEY, value).apply()
        current = value
    }

    /** Distribución del diseño activo (columnas/orden/
     * orientación por pantalla). */
    val layout: LayoutSpec
        get() = CSploitLayouts.forDesign(current)

    fun layoutFor(design: Int): LayoutSpec =
        CSploitLayouts.forDesign(design)

    /** Riel lateral: opción 1 y futuristas 1, 5 y 9. */
    val sideRail: Boolean
        get() = current in setOf(OPTION_1, OPTION_4, OPTION_8, OPTION_12, OPTION_14, OPTION_17, OPTION_21)
}

private class Palette(
    val background: Color, val surface: Color, val low: Color,
    val high: Color, val highest: Color, val variant: Color,
    val primary: Color, val secondary: Color, val tertiary: Color,
    val primaryContainer: Color, val secondaryContainer: Color,
    val tertiaryContainer: Color, val outline: Color,
    val outlineVariant: Color, val heroA: Color, val heroB: Color,
    val tintA: Color, val radiusCard: Dp,
    val screenPadding: Dp = 20.dp, val itemGap: Dp = 12.dp,
    val sectionGap: Dp = 24.dp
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
    tintA = Color(0xFF10294D), radiusCard = 24.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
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
    tintA = Color(0xFF0E2450), radiusCard = 22.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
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
    tintA = Color(0xFF38102E), radiusCard = 20.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 28.dp
)

private val Palette4 = Palette(
    background = Color(0xFF05090D), surface = Color(0xFF0A161C),
    low = Color(0xFF081014), high = Color(0xFF12343B),
    highest = Color(0xFF1A4E56), variant = Color(0xFF0F312F),
    primary = Color(0xFF3ED1DE), secondary = Color(0xFF2DD4A7),
    tertiary = Color(0xFF36D2C2),
    primaryContainer = Color(0xFF154148),
    secondaryContainer = Color(0xFF104238),
    tertiaryContainer = Color(0xFF0F2D33),
    outline = Color(0xFF277D87), outlineVariant = Color(0xFF1A4E56),
    heroA = Color(0xFF194F56), heroB = Color(0xFF135043),
    tintA = Color(0xFF12353B), radiusCard = 18.dp,
    screenPadding = 16.dp, itemGap = 10.dp,
    sectionGap = 20.dp
)
private val Palette5 = Palette(
    background = Color(0xFF04070A), surface = Color(0xFF09121A),
    low = Color(0xFF060C12), high = Color(0xFF132E3C),
    highest = Color(0xFF1C465A), variant = Color(0xFF102239),
    primary = Color(0xFF49C0F0), secondary = Color(0xFF3B82F6),
    tertiary = Color(0xFF42A1F3),
    primaryContainer = Color(0xFF173B4A),
    secondaryContainer = Color(0xFF13294C),
    tertiaryContainer = Color(0xFF102833),
    outline = Color(0xFF2C7290), outlineVariant = Color(0xFF1C465A),
    heroA = Color(0xFF1C485A), heroB = Color(0xFF17325D),
    tintA = Color(0xFF13303D), radiusCard = 14.dp,
    screenPadding = 18.dp, itemGap = 10.dp,
    sectionGap = 20.dp
)
private val Palette6 = Palette(
    background = Color(0xFF06090C), surface = Color(0xFF0D151C),
    low = Color(0xFF0A0F14), high = Color(0xFF1B323E),
    highest = Color(0xFF274C5C), variant = Color(0xFF1D1F3C),
    primary = Color(0xFF64CBF3), secondary = Color(0xFF7C5CFF),
    tertiary = Color(0xFF7094F9),
    primaryContainer = Color(0xFF203F4D),
    secondaryContainer = Color(0xFF272050),
    tertiaryContainer = Color(0xFF172C36),
    outline = Color(0xFF3D7992), outlineVariant = Color(0xFF274C5C),
    heroA = Color(0xFF274D5D), heroB = Color(0xFF2F2661),
    tintA = Color(0xFF1B343F), radiusCard = 16.dp,
    screenPadding = 20.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette7 = Palette(
    background = Color(0xFF040A12), surface = Color(0xFF0A1622),
    low = Color(0xFF07101A), high = Color(0xFF142F3E),
    highest = Color(0xFF1D4456), variant = Color(0xFF0E213E),
    primary = Color(0xFF48B1D1), secondary = Color(0xFF2563EB),
    tertiary = Color(0xFF368ADE),
    primaryContainer = Color(0xFF173947),
    secondaryContainer = Color(0xFF0D234F),
    tertiaryContainer = Color(0xFF102834),
    outline = Color(0xFF2C6B82), outlineVariant = Color(0xFF1D4456),
    heroA = Color(0xFF1C4455), heroB = Color(0xFF10295E),
    tintA = Color(0xFF132F3C), radiusCard = 20.dp,
    screenPadding = 20.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette8 = Palette(
    background = Color(0xFF050A10), surface = Color(0xFF0B1620),
    low = Color(0xFF081018), high = Color(0xFF152D3D),
    highest = Color(0xFF1E4156), variant = Color(0xFF0E303D),
    primary = Color(0xFF49A5D4), secondary = Color(0xFF22D3EE),
    tertiary = Color(0xFF36BCE1),
    primaryContainer = Color(0xFF183547),
    secondaryContainer = Color(0xFF0D424E),
    tertiaryContainer = Color(0xFF112633),
    outline = Color(0xFF2D6583), outlineVariant = Color(0xFF1E4156),
    heroA = Color(0xFF1D4055), heroB = Color(0xFF0F505E),
    tintA = Color(0xFF142C3B), radiusCard = 12.dp,
    screenPadding = 14.dp, itemGap = 8.dp,
    sectionGap = 16.dp
)
private val Palette9 = Palette(
    background = Color(0xFF040B18), surface = Color(0xFF0A1830),
    low = Color(0xFF071224), high = Color(0xFF15344F),
    highest = Color(0xFF1E4C6A), variant = Color(0xFF16234B),
    primary = Color(0xFF4CC5F0), secondary = Color(0xFF6366F1),
    tertiary = Color(0xFF5896F0),
    primaryContainer = Color(0xFF183F54),
    secondaryContainer = Color(0xFF1F2455),
    tertiaryContainer = Color(0xFF112C3F),
    outline = Color(0xFF2E779A), outlineVariant = Color(0xFF1E4C6A),
    heroA = Color(0xFF1D4C64), heroB = Color(0xFF252B64),
    tintA = Color(0xFF143448), radiusCard = 22.dp,
    screenPadding = 20.dp, itemGap = 14.dp,
    sectionGap = 28.dp
)
private val Palette10 = Palette(
    background = Color(0xFF060B10), surface = Color(0xFF0D1822),
    low = Color(0xFF0A1219), high = Color(0xFF183243),
    highest = Color(0xFF22495F), variant = Color(0xFF1F2240),
    primary = Color(0xFF53BCEE), secondary = Color(0xFF8B5CF6),
    tertiary = Color(0xFF6F8CF2),
    primaryContainer = Color(0xFF1C3D4E),
    secondaryContainer = Color(0xFF2B2250),
    tertiaryContainer = Color(0xFF142B38),
    outline = Color(0xFF347292), outlineVariant = Color(0xFF22495F),
    heroA = Color(0xFF21495E), heroB = Color(0xFF352760),
    tintA = Color(0xFF173241), radiusCard = 18.dp,
    screenPadding = 18.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette11 = Palette(
    background = Color(0xFF050A16), surface = Color(0xFF0B1830),
    low = Color(0xFF081123), high = Color(0xFF17324E),
    highest = Color(0xFF224869), variant = Color(0xFF12274C),
    primary = Color(0xFF57B8EE), secondary = Color(0xFF3B82F6),
    tertiary = Color(0xFF499DF2),
    primaryContainer = Color(0xFF1C3B52),
    secondaryContainer = Color(0xFF142C55),
    tertiaryContainer = Color(0xFF14293D),
    outline = Color(0xFF357098), outlineVariant = Color(0xFF224869),
    heroA = Color(0xFF224762), heroB = Color(0xFF183464),
    tintA = Color(0xFF173046), radiusCard = 24.dp,
    screenPadding = 22.dp, itemGap = 14.dp,
    sectionGap = 28.dp
)
private val Palette12 = Palette(
    background = Color(0xFF040810), surface = Color(0xFF0A1424),
    low = Color(0xFF070E1A), high = Color(0xFF132C43),
    highest = Color(0xFF1C425E), variant = Color(0xFF0E1F40),
    primary = Color(0xFF45ACE5), secondary = Color(0xFF2563EB),
    tertiary = Color(0xFF3588E8),
    primaryContainer = Color(0xFF16364C),
    secondaryContainer = Color(0xFF0D214D),
    tertiaryContainer = Color(0xFF102636),
    outline = Color(0xFF2A688E), outlineVariant = Color(0xFF1C425E),
    heroA = Color(0xFF1B415B), heroB = Color(0xFF10285D),
    tintA = Color(0xFF122C3F), radiusCard = 16.dp,
    screenPadding = 16.dp, itemGap = 10.dp,
    sectionGap = 20.dp
)
private val Palette13 = Palette(
    background = Color(0xFF040A10), surface = Color(0xFF0A1822),
    low = Color(0xFF071119), high = Color(0xFF1A333B),
    highest = Color(0xFF294A51), variant = Color(0xFF2C2231),
    primary = Color(0xFF70BEC0), secondary = Color(0xFFFF5C8A),
    tertiary = Color(0xFFB88DA5),
    primaryContainer = Color(0xFF223C41),
    secondaryContainer = Color(0xFF4A2132),
    tertiaryContainer = Color(0xFF172A30),
    outline = Color(0xFF427379), outlineVariant = Color(0xFF294A51),
    heroA = Color(0xFF2A494E), heroB = Color(0xFF5C273B),
    tintA = Color(0xFF1C3237), radiusCard = 20.dp,
    screenPadding = 20.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)

private val Palette14 = Palette(
    background = Color(0xFF050D09), surface = Color(0xFF091A13),
    low = Color(0xFF07120D), high = Color(0xFF103223),
    highest = Color(0xFF164A34), variant = Color(0xFF08252B),
    primary = Color(0xFF41D494), secondary = Color(0xFF1ED8FF),
    tertiary = Color(0xFF61DBA6),
    primaryContainer = Color(0xFF143D2B),
    secondaryContainer = Color(0xFF073640),
    tertiaryContainer = Color(0xFF0F291E),
    outline = Color(0xFF2D9568), outlineVariant = Color(0xFF184934),
    heroA = Color(0xFF184E37), heroB = Color(0xFF083E49),
    tintA = Color(0xFF123626), radiusCard = 14.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette15 = Palette(
    background = Color(0xFF0C060B), surface = Color(0xFF180C16),
    low = Color(0xFF110910), high = Color(0xFF2D162A),
    highest = Color(0xFF421F3F), variant = Color(0xFF18082B),
    primary = Color(0xFFB84BAD), secondary = Color(0xFFA45BFF),
    tertiary = Color(0xFFC874C0),
    primaryContainer = Color(0xFF371B34),
    secondaryContainer = Color(0xFF210740),
    tertiaryContainer = Color(0xFF251323),
    outline = Color(0xFF853D7D), outlineVariant = Color(0xFF41203E),
    heroA = Color(0xFF462042), heroB = Color(0xFF250849),
    tintA = Color(0xFF30172E), radiusCard = 14.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette16 = Palette(
    background = Color(0xFF07070B), surface = Color(0xFF0F0D16),
    low = Color(0xFF0B0A10), high = Color(0xFF1B182A),
    highest = Color(0xFF26233E), variant = Color(0xFF08162B),
    primary = Color(0xFF7D74BA), secondary = Color(0xFF3D8BFF),
    tertiary = Color(0xFF867DBF),
    primaryContainer = Color(0xFF211E34),
    secondaryContainer = Color(0xFF071E40),
    tertiaryContainer = Color(0xFF171523),
    outline = Color(0xFF4C457D), outlineVariant = Color(0xFF27233D),
    heroA = Color(0xFF282442), heroB = Color(0xFF082249),
    tintA = Color(0xFF1D1A2D), radiusCard = 14.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette17 = Palette(
    background = Color(0xFF090909), surface = Color(0xFF121211),
    low = Color(0xFF0D0D0C), high = Color(0xFF222120),
    highest = Color(0xFF32302F), variant = Color(0xFF08252B),
    primary = Color(0xFF8D8582), secondary = Color(0xFF1ED8FF),
    tertiary = Color(0xFFA39C9A),
    primaryContainer = Color(0xFF2A2827),
    secondaryContainer = Color(0xFF073640),
    tertiaryContainer = Color(0xFF1D1C1B),
    outline = Color(0xFF655F5D), outlineVariant = Color(0xFF32302F),
    heroA = Color(0xFF353231), heroB = Color(0xFF083E49),
    tintA = Color(0xFF252322), radiusCard = 14.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette18 = Palette(
    background = Color(0xFF06070C), surface = Color(0xFF0C0E18),
    low = Color(0xFF090A11), high = Color(0xFF151A2D),
    highest = Color(0xFF1E2543), variant = Color(0xFF18082B),
    primary = Color(0xFF6576C4), secondary = Color(0xFFA45BFF),
    tertiary = Color(0xFF7382C9),
    primaryContainer = Color(0xFF1A1F37),
    secondaryContainer = Color(0xFF210740),
    tertiaryContainer = Color(0xFF131625),
    outline = Color(0xFF3C4986), outlineVariant = Color(0xFF1F2542),
    heroA = Color(0xFF202746), heroB = Color(0xFF250849),
    tintA = Color(0xFF171C30), radiusCard = 14.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette19 = Palette(
    background = Color(0xFF050D06), surface = Color(0xFF0A1A0B),
    low = Color(0xFF071208), high = Color(0xFF113114),
    highest = Color(0xFF17491B), variant = Color(0xFF0C2716),
    primary = Color(0xFF7CDF84), secondary = Color(0xFF22E06B),
    tertiary = Color(0xFF63D96D),
    primaryContainer = Color(0xFF153D18),
    secondaryContainer = Color(0xFF0E391F),
    tertiaryContainer = Color(0xFF0F2911),
    outline = Color(0xFF2F9337), outlineVariant = Color(0xFF19481D),
    heroA = Color(0xFF194D1D), heroB = Color(0xFF104123),
    tintA = Color(0xFF123515), radiusCard = 14.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette20 = Palette(
    background = Color(0xFF0D0605), surface = Color(0xFF1B0C09),
    low = Color(0xFF130907), high = Color(0xFF33150F),
    highest = Color(0xFF4C1D15), variant = Color(0xFF2B1C08),
    primary = Color(0xFFD8543C), secondary = Color(0xFFFF9F1A),
    tertiary = Color(0xFFDF715D),
    primaryContainer = Color(0xFF3F1A13),
    secondaryContainer = Color(0xFF402807),
    tertiaryContainer = Color(0xFF2A120E),
    outline = Color(0xFF983B2A), outlineVariant = Color(0xFF4A1F17),
    heroA = Color(0xFF501F16), heroB = Color(0xFF492E08),
    tintA = Color(0xFF371711), radiusCard = 14.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette21 = Palette(
    background = Color(0xFF06080C), surface = Color(0xFF0B0F19),
    low = Color(0xFF080B12), high = Color(0xFF131C2F),
    highest = Color(0xFF1A2946), variant = Color(0xFF08252B),
    primary = Color(0xFF4771C7), secondary = Color(0xFF1ED8FF),
    tertiary = Color(0xFF6A8CD2),
    primaryContainer = Color(0xFF17233A),
    secondaryContainer = Color(0xFF073640),
    tertiaryContainer = Color(0xFF111827),
    outline = Color(0xFF35528D), outlineVariant = Color(0xFF1C2945),
    heroA = Color(0xFF1C2B4A), heroB = Color(0xFF083E49),
    tintA = Color(0xFF141E33), radiusCard = 14.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette22 = Palette(
    background = Color(0xFF050D05), surface = Color(0xFF091B08),
    low = Color(0xFF071306), high = Color(0xFF0F340E),
    highest = Color(0xFF144E13), variant = Color(0xFF2A2609),
    primary = Color(0xFF8CEB8B), secondary = Color(0xFFF5D90A),
    tertiary = Color(0xFF5BE25A),
    primaryContainer = Color(0xFF124012),
    secondaryContainer = Color(0xFF3E3809),
    tertiaryContainer = Color(0xFF0E2B0D),
    outline = Color(0xFF289B27), outlineVariant = Color(0xFF164C15),
    heroA = Color(0xFF155214), heroB = Color(0xFF47400B),
    tintA = Color(0xFF103810), radiusCard = 14.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)
private val Palette23 = Palette(
    background = Color(0xFF0D0506), surface = Color(0xFF1B090B),
    low = Color(0xFF130708), high = Color(0xFF340F14),
    highest = Color(0xFF4D141C), variant = Color(0xFF2B1C08),
    primary = Color(0xFFDD4358), secondary = Color(0xFFFF9F1A),
    tertiary = Color(0xFFE15B6D),
    primaryContainer = Color(0xFF3F1218),
    secondaryContainer = Color(0xFF402807),
    tertiaryContainer = Color(0xFF2B0D11),
    outline = Color(0xFF9A2837), outlineVariant = Color(0xFF4B161D),
    heroA = Color(0xFF51151D), heroB = Color(0xFF492E08),
    tintA = Color(0xFF381015), radiusCard = 14.dp,
    screenPadding = 16.dp, itemGap = 12.dp,
    sectionGap = 24.dp
)

object CSploitTokens {
    private val palette: Palette
        get() = when (CSploitDesign.current) {
            CSploitDesign.OPTION_1 -> Palette1
            CSploitDesign.OPTION_2 -> Palette2
            CSploitDesign.OPTION_3 -> Palette3
            CSploitDesign.OPTION_4 -> Palette4
            CSploitDesign.OPTION_5 -> Palette5
            CSploitDesign.OPTION_6 -> Palette6
            CSploitDesign.OPTION_7 -> Palette7
            CSploitDesign.OPTION_8 -> Palette8
            CSploitDesign.OPTION_9 -> Palette9
            CSploitDesign.OPTION_10 -> Palette10
            CSploitDesign.OPTION_11 -> Palette11
            CSploitDesign.OPTION_12 -> Palette12
            CSploitDesign.OPTION_13 -> Palette13
            CSploitDesign.OPTION_14 -> Palette14
            CSploitDesign.OPTION_15 -> Palette15
            CSploitDesign.OPTION_16 -> Palette16
            CSploitDesign.OPTION_17 -> Palette17
            CSploitDesign.OPTION_18 -> Palette18
            CSploitDesign.OPTION_19 -> Palette19
            CSploitDesign.OPTION_20 -> Palette20
            CSploitDesign.OPTION_21 -> Palette21
            CSploitDesign.OPTION_22 -> Palette22
            CSploitDesign.OPTION_23 -> Palette23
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
    /** Distribución activa: misma fuente que
     * CSploitDesign.layout, para quien ya usa tokens. */
    val Layout: LayoutSpec get() = CSploitDesign.layout
    val ScreenPadding: Dp get() = palette.screenPadding
    val SectionGap: Dp get() = palette.sectionGap
    val ItemGap: Dp get() = palette.itemGap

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
