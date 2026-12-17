package org.csploit.android.gui.dialogs

import android.view.View
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.unit.dp
import androidx.lifecycle.setViewTreeLifecycleOwner
import androidx.lifecycle.setViewTreeViewModelStoreOwner
import androidx.savedstate.setViewTreeSavedStateRegistryOwner
import org.csploit.android.ui.compose.CSploitTheme

/**
 * Contenido Compose de los diálogos clásicos.
 *
 * La API pública de cada diálogo (constructor + `show()`, usada
 * desde cualquier pantalla y también desde hilos con latch) se
 * conserva: el cascarón sigue siendo el `AlertDialog` de
 * AppCompat (título, icono y botones), pero todo el contenido
 * es Compose puro con [CSploitTheme], sin layouts XML. El [ComposeView] recibe los owners de la
 * actividad anfitriona para que la composición viva y muera
 * con ella.
 */
internal object DialogMessages {

    /** Vista Compose lista para `AlertDialog.setView`. */
    fun composeView(
        activity: ComponentActivity,
        content: @Composable () -> Unit
    ): View {
        val dark = activity.getSharedPreferences("THEME", 0)
            .getBoolean("isDark", true)
        val view = ComposeView(activity)
        view.setViewTreeLifecycleOwner(activity)
        view.setViewTreeSavedStateRegistryOwner(activity)
        view.setViewTreeViewModelStoreOwner(activity)
        view.setContent {
            CSploitTheme(dark = dark) {
                Surface(color = MaterialTheme.colorScheme.surface) {
                    content()
                }
            }
        }
        return view
    }

    /**
     * Mensaje desplazable y con altura acotada (60 % de la
     * pantalla): con textos enormes el título y los botones
     * SI/NO u Ok quedan siempre visibles y pulsables, y el
     * texto completo se lee desplazando.
     */
    fun scrollable(
        activity: ComponentActivity,
        message: CharSequence?
    ): View = composeView(activity) {
        MessageText(message)
    }

    @Composable
    fun MessageText(message: CharSequence?) {
        val maxHeight = (LocalConfiguration.current.screenHeightDp * 0.6f).dp
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = maxHeight)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 12.dp)
        ) {
            SelectionContainer {
                Text(
                    text = message?.toString() ?: "",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
        }
    }
}
