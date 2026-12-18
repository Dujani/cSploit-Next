package org.csploit.android.ui.compose

import junit.framework.TestCase

/**
 * Manifiesto de distribución por diseño: 23 diseños, columnas
 * utilizables en vertical, orden héroe/buscador/filtros como
 * permutación completa y diseño 3 (principal) sin regresión
 * respecto a la distribución que ya tenía cada pantalla.
 */
class LayoutSpecTest : TestCase() {

    fun testTwentyThreeDesignsWithUsableColumns() {
        assertEquals(23, CSploitLayouts.all.size)
        assertEquals(
            (1..23).toList(),
            CSploitLayouts.all.map { it.design }
        )
        for (spec in CSploitLayouts.all) {
            for (screen in listOf(
                spec.devices, spec.network,
                spec.tools, spec.settings
            )) {
                assertTrue(
                    "diseño " + spec.design,
                    screen.columns in 1..2
                )
            }
            // Dos columnas solo con baldosa vertical en
            // dispositivos/red/ajustes: una fila horizontal
            // a media pantalla recortaría los datos reales.
            // Herramientas admite fila en 2 columnas porque
            // ya funcionaba así en el diseño principal.
            for (screen in listOf(
                spec.devices, spec.network, spec.settings
            )) {
                if (screen.columns == 2)
                    assertEquals(
                        CardOrientation.VERTICAL,
                        screen.orientation
                    )
            }
        }
    }

    fun testOrderIsCompletePermutation() {
        val blocks = setOf(
            LayoutBlock.HERO, LayoutBlock.SEARCH,
            LayoutBlock.FILTERS
        )
        for (spec in CSploitLayouts.all) {
            for (screen in listOf(
                spec.devices, spec.network, spec.tools
            )) {
                assertEquals(blocks, screen.order.toSet())
                assertEquals(3, screen.order.size)
            }
            // Ajustes no tiene buscador ni filtros: no se
            // inventa un orden para esa pantalla.
            assertTrue(spec.settings.order.isEmpty())
        }
    }

    fun testDesign3PreservesPreviousDistribution() {
        val spec = CSploitLayouts.forDesign(3)
        assertEquals(1, spec.devicesColumns)
        assertEquals(
            listOf(
                LayoutBlock.HERO, LayoutBlock.FILTERS,
                LayoutBlock.SEARCH
            ),
            spec.devices.order
        )
        assertEquals(
            CardOrientation.HORIZONTAL_ICON_RIGHT,
            spec.devices.orientation
        )
        assertEquals(2, spec.networkColumns)
        assertEquals(
            listOf(
                LayoutBlock.HERO, LayoutBlock.SEARCH,
                LayoutBlock.FILTERS
            ),
            spec.network.order
        )
        assertEquals(
            CardOrientation.VERTICAL, spec.network.orientation
        )
        assertEquals(2, spec.toolsColumns)
        assertEquals(
            listOf(
                LayoutBlock.SEARCH, LayoutBlock.FILTERS,
                LayoutBlock.HERO
            ),
            spec.tools.order
        )
        assertEquals(
            CardOrientation.HORIZONTAL_ICON_LEFT,
            spec.tools.orientation
        )
        assertEquals(1, spec.settingsColumns)
        assertEquals(
            CardOrientation.HORIZONTAL_ICON_LEFT,
            spec.settings.orientation
        )
    }

    fun testUnknownDesignFallsBackToPrincipal() {
        assertEquals(3, CSploitLayouts.forDesign(0).design)
        assertEquals(3, CSploitLayouts.forDesign(99).design)
    }

    fun testDesignsActuallyDifferInDistribution() {
        // La reconstrucción no es solo color: debe haber
        // variedad real de columnas, órdenes y orientaciones.
        val columns = CSploitLayouts.all.flatMap {
            listOf(
                it.devicesColumns, it.networkColumns,
                it.toolsColumns, it.settingsColumns
            )
        }.toSet()
        assertEquals(setOf(1, 2), columns)
        val orders = CSploitLayouts.all.flatMap {
            listOf(it.devices.order, it.network.order, it.tools.order)
        }.toSet()
        assertTrue(orders.size >= 4)
        val orientations = CSploitLayouts.all.flatMap {
            listOf(
                it.devices.orientation, it.network.orientation,
                it.tools.orientation, it.settings.orientation
            )
        }.toSet()
        assertEquals(CardOrientation.values().toSet(), orientations)
    }
}
