package org.csploit.android.ui.compose

import androidx.compose.foundation.Image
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.csploit.android.R

private val DarkColors = darkColorScheme(
    primary = Color(0xFF39FF6A),
    onPrimary = Color(0xFF031507),
    primaryContainer = Color(0xFF0B3316),
    onPrimaryContainer = Color(0xFFB9FFC9),
    secondary = Color(0xFF22C55E),
    onSecondary = Color(0xFF031507),
    background = Color(0xFF020604),
    onBackground = Color(0xFFF2FFF4),
    surface = Color(0xFF07110A),
    onSurface = Color(0xFFF2FFF4),
    surfaceVariant = Color(0xFF0B1A0F),
    onSurfaceVariant = Color(0xFFC7DCCB),
    outline = Color(0xFF2F7A44),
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

/** Tema Compose con la paleta diseno 03 ya elegida por Dujani. */
@Composable
fun CSploitTheme(dark: Boolean = true, content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (dark) DarkColors else LightColors,
        typography = Typography(),
        shapes = Shapes(
            extraSmall = RoundedCornerShape(10.dp),
            small = RoundedCornerShape(14.dp),
            medium = RoundedCornerShape(20.dp),
            large = RoundedCornerShape(26.dp),
            extraLarge = RoundedCornerShape(32.dp)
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
