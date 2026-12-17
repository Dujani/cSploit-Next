package org.csploit.android.ui.compose

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R

/**
 * Menús Compose que sustituyen a los menús ActionBar/ActionMode
 * XML: cada pantalla declara sus acciones reales (título,
 * visibilidad, habilitado y marcado dinámicos) y la cabecera
 * de marca las muestra en un DropdownMenu, sin ActionBar.
 */

/** Acción de menú: equivalente a un ítem del menú clásico. */
data class ComposeMenuAction(
    val title: String,
    val visible: Boolean = true,
    val enabled: Boolean = true,
    /** null = no marcable; true/false = marcado actual. */
    val checked: Boolean? = null,
    val iconRes: Int = 0,
    val onClick: () -> Unit
)

/**
 * Botón ⋮ con DropdownMenu. [actions] se invoca en composición
 * (y de nuevo al abrir/cerrar), así que el estado Compose que
 * lea (checked/enabled/visible) se refresca de verdad.
 */
@Composable
fun ComposeOverflowMenuButton(
    actions: @Composable () -> List<ComposeMenuAction>,
    modifier: Modifier = Modifier,
    contentDescription: String = "Opciones"
) {
    val colors = MaterialTheme.colorScheme
    var expanded by remember { mutableStateOf(false) }
    val visibleActions = actions().filter { it.visible }
    if (visibleActions.isEmpty())
        return
    Box(modifier = modifier) {
        IconButton(onClick = { expanded = true }) {
            Icon(
                painter = painterResource(R.drawable.ic_ui_more),
                contentDescription = contentDescription,
                tint = colors.onSurface,
                modifier = Modifier.size(24.dp)
            )
        }
        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
            modifier = Modifier.background(colors.surface)
        ) {
            for (action in visibleActions) {
                DropdownMenuItem(
                    text = {
                        Text(
                            text = action.title,
                            color = if (action.enabled)
                                colors.onSurface
                            else colors.onSurfaceVariant,
                            fontSize = 14.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    },
                    leadingIcon = when {
                        action.checked != null -> {
                            {
                                Text(
                                    text = if (action.checked)
                                        "✓" else "",
                                    color = colors.primary,
                                    fontSize = 16.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.width(20.dp)
                                )
                            }
                        }
                        action.iconRes != 0 -> {
                            {
                                Image(
                                    painter = painterResource(
                                        action.iconRes
                                    ),
                                    contentDescription = null,
                                    modifier = Modifier.size(20.dp),
                                    contentScale = ContentScale.Fit
                                )
                            }
                        }
                        else -> null
                    },
                    enabled = action.enabled,
                    onClick = {
                        expanded = false
                        action.onClick()
                    }
                )
            }
        }
    }
}

/**
 * Cabecera de marca Compose que sustituye a la ActionBar:
 * volver (si la pantalla no trae ya el suyo), icono + nombre
 * cSploit completos sin recorte (ic_csploit_lockup) y menú
 * ⋮ de la pantalla. Nada junto a la marca, como antes.
 */
@Composable
fun ComposeBrandTopBar(
    onBack: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
    actions: @Composable () -> List<ComposeMenuAction> =
        { emptyList() }
) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(56.dp)
            .background(colors.background)
            .padding(horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (onBack != null) {
            IconButton(onClick = onBack) {
                Icon(
                    painter = painterResource(
                        R.drawable.ic_ui_back
                    ),
                    contentDescription = "Volver",
                    tint = colors.onSurface,
                    modifier = Modifier.size(24.dp)
                )
            }
        } else {
            Spacer(Modifier.width(12.dp))
        }
        CSploitBrandHeader()
        Spacer(Modifier.weight(1f))
        ComposeOverflowMenuButton(actions = actions)
    }
}

/**
 * Barra de selección Compose que sustituye al ActionMode:
 * cerrar, título con el conteo real y acción principal.
 */
@Composable
fun ComposeSelectionBar(
    title: String,
    actionTitle: String,
    actionIconRes: Int,
    actionEnabled: Boolean,
    onAction: () -> Unit,
    onClose: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(56.dp)
            .background(colors.surface)
            .padding(horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        IconButton(onClick = onClose) {
            Text(
                text = "✕",
                color = colors.onSurface,
                fontSize = 20.sp
            )
        }
        Text(
            text = title,
            color = colors.onSurface,
            fontSize = 16.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        IconButton(
            onClick = onAction,
            enabled = actionEnabled
        ) {
            Image(
                painter = painterResource(actionIconRes),
                contentDescription = actionTitle,
                modifier = Modifier.size(24.dp),
                contentScale = ContentScale.Fit,
                alpha = if (actionEnabled) 1f else 0.4f
            )
        }
        Text(
            text = actionTitle,
            color = if (actionEnabled) colors.onSurface
            else colors.onSurfaceVariant,
            fontSize = 14.sp,
            maxLines = 1,
            modifier = Modifier.padding(end = 8.dp)
        )
    }
}
