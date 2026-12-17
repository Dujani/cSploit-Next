package org.csploit.android.gui

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.LocalTextSelectionColors
import androidx.compose.foundation.text.selection.TextSelectionColors
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEvent
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.isCtrlPressed
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.abs

/**
 * Consola Compose pura de la Terminal integrada: se escribe dentro
 * de la propia terminal, sin campo ni botón aparte. Al tocarla
 * aparece el teclado, el prompt queda visible al final y Enter
 * ejecuta la línea. Flechas arriba/abajo recorren el historial de
 * comandos (teclado físico; en el teclado en pantalla no hay
 * flechas en todos los teclados, ahí el historial no se promete).
 *
 * Todo lo ya impreso es intocable: solo se edita la línea del
 * prompt (desde `promptStart` hasta el final). La salida que
 * llega mientras se escribe se inserta antes del prompt,
 * conservando lo tecleado. Sin prompt (comando en marcha) la
 * última línea es la entrada estándar del proceso.
 *
 * Sustituye a la antigua TerminalView (AppCompatEditText en
 * AndroidView) con el mismo comportamiento real sobre
 * [BasicTextField]/[TextFieldValue]. El estado vive fuera de la
 * composición (lo guarda la Activity) para que la consola
 * sobreviva a recomposiciones y a que la pantalla se reconstruya,
 * igual que la vista anterior. Como aquella, se manipula desde el
 * hilo principal.
 */
class TerminalConsoleState {

    /** Recibe cada línea enviada con Enter. */
    interface OnSubmitListener {
        /**
         * @return true si la línea fue un comando (entra en el
         * historial); false si fue entrada estándar de un proceso
         * (puede ser una contraseña: nunca al historial).
         */
        fun onSubmit(line: String): Boolean

        /** Ctrl+C: detener el proceso en marcha. */
        fun onInterrupt()

        /** Ctrl+L: limpiar la consola. */
        fun onClear()
    }

    private var listener: OnSubmitListener? = null

    /** Texto completo (impreso + prompt + entrada) y cursor. */
    var value: TextFieldValue by mutableStateOf(TextFieldValue(""))
        private set

    /** Inicio de la zona editable (tras el prompt). */
    private var promptStart = 0

    /** Prompt visible actual, o "" con comando en marcha. */
    private var promptText = ""
    private var promptVisible = false

    private val history: MutableList<String> = ArrayList()
    private var historyIndex = -1
    private var historyDraft = ""

    /** Seguir la salida nueva solo si el usuario está abajo. */
    var followOutput: Boolean by mutableStateOf(true)
        internal set

    /** Scroll propio de la consola, a altura completa. */
    val scrollState = ScrollState(0)

    /** Foco de la consola, para pedir teclado desde fuera. */
    val focusRequester = FocusRequester()

    /** Peticiones de foco+teclado; las atiende el composable. */
    var keyboardRequests: Int by mutableIntStateOf(0)
        private set

    /** Peticiones de bajar al fondo; las atiende el composable. */
    var scrollRequests: Int by mutableIntStateOf(0)
        private set

    fun setOnSubmitListener(listener: OnSubmitListener?) {
        this.listener = listener
    }

    /** Texto completo de la consola, para copiar la salida. */
    val text: String
        get() = value.text

    // ------------------------------------------------------------------
    // Prompt y salida
    // ------------------------------------------------------------------

    /** Muestra el prompt al inicio de la línea de entrada. */
    fun showPrompt(prompt: String?) {
        followOutput = true
        val next = prompt ?: ""
        if (promptVisible) {
            setPromptText(next)
            return
        }
        var text = value.text
        if (promptStart > text.length)
            promptStart = text.length
        // La línea de entrada puede traer texto tecleado durante el
        // comando: el prompt va delante, sin borrarlo.
        if (promptStart > 0 && text[promptStart - 1] != '\n') {
            text = text.substring(0, promptStart) + "\n" +
                    text.substring(promptStart)
            promptStart++
        }
        text = text.substring(0, promptStart) + next +
                text.substring(promptStart)
        promptStart += next.length
        promptText = next
        promptVisible = true
        value = TextFieldValue(text, TextRange(text.length))
        trimIfNeeded()
        scrollToBottom()
    }

    /** Cambia el prompt visible conservando lo tecleado. */
    fun setPromptText(prompt: String?) {
        val next = prompt ?: ""
        val text = value.text
        val promptBegin = promptStart - promptText.length
        if (promptBegin < 0 || promptStart > text.length) {
            showPrompt(next)
            return
        }
        val updated = text.substring(0, promptBegin) + next +
                text.substring(promptStart)
        promptStart = promptBegin + next.length
        promptText = next
        promptVisible = true
        value = TextFieldValue(updated, TextRange(updated.length))
    }

    /**
     * Imprime una línea de salida antes del prompt, conservando lo
     * que el usuario esté tecleando.
     */
    fun appendOutputLine(line: String?) {
        val text = value.text
        val out = (line ?: "") + "\n"
        var insertAt = promptStart - promptText.length
        if (insertAt < 0 || insertAt > text.length)
            insertAt = text.length
        val updated = text.substring(0, insertAt) + out +
                text.substring(insertAt)
        promptStart += out.length
        // El cursor sigue en la línea de entrada (al final, como
        // hacía setSelection(length) en la vista anterior).
        value = TextFieldValue(updated, TextRange(updated.length))
        trimIfNeeded()
        scrollToBottom()
    }

    /** Pone texto en la línea de entrada (comando de ejemplo). */
    fun setInputText(input: String?) {
        val text = value.text
        val updated = text.substring(0, promptStart) + (input ?: "")
        value = TextFieldValue(updated, TextRange(updated.length))
        historyIndex = -1
        requestFocusAndKeyboard()
    }

    fun currentInput(): String {
        val text = value.text
        if (promptStart > text.length)
            return ""
        return text.substring(promptStart)
    }

    /** Limpia la consola y deja el prompt. */
    fun clearConsole(prompt: String?) {
        value = TextFieldValue("")
        promptStart = 0
        promptText = ""
        promptVisible = false
        showPrompt(prompt)
    }

    private fun trimIfNeeded() {
        val text = value.text
        if (text.length <= MAX_CHARS)
            return
        val promptBegin = promptStart - promptText.length
        var excess = text.length - MAX_CHARS
        if (excess >= promptBegin)
            excess = maxOf(0, promptBegin - 1)
        if (excess <= 0)
            return
        // Cortar por un salto de línea para no partir una línea.
        var cut = excess
        while (cut < promptBegin && text[cut] != '\n')
            cut++
        if (cut < promptBegin)
            cut++
        val updated = text.substring(cut)
        promptStart -= cut
        value = TextFieldValue(updated, TextRange(updated.length))
    }

    private fun scrollToBottom() {
        if (!followOutput)
            return
        // El desplazamiento real lo hace el composable, que es
        // quien puede suspender sobre el ScrollState.
        scrollRequests++
    }

    // followOutput se actualiza al desplazar con el dedo (lo
    // observa el composable sobre scrollState), no al crecer el
    // contenido: al llegar salida nueva el máximo crece y
    // parecería que el usuario subió.

    // ------------------------------------------------------------------
    // Entrada: Enter, historial, Ctrl+C/L, teclado al tocar
    // ------------------------------------------------------------------

    /**
     * Edición del usuario sobre el BasicTextField. Nada de editar
     * lo impreso ni el prompt: se revierte cualquier cambio que
     * lo toque y el cursor nunca entra en esa zona.
     */
    internal fun onValueChange(newValue: TextFieldValue) {
        val old = value
        if (newValue.text == old.text) {
            // Solo se movió el cursor/la selección: nunca dentro
            // de lo impreso ni del prompt.
            value = if (newValue.selection.start < promptStart)
                newValue.copy(selection = TextRange(promptStart))
            else
                newValue
            return
        }
        if (editStart(old.text, newValue.text) < promptStart) {
            // Cambio que toca lo impreso o el prompt (p. ej.
            // borrar hacia atrás desde el inicio de la entrada):
            // se revierte y el cursor va al final.
            value = TextFieldValue(
                old.text, TextRange(old.text.length)
            )
            return
        }
        // Enter dentro del texto (teclado en pantalla en modo
        // multilínea o pegado con saltos): la primera línea se
        // ejecuta como si se hubiera pulsado Enter y el resto
        // queda como entrada nueva, con los saltos a espacios.
        val input = newValue.text.substring(promptStart)
        val newline = input.indexOf('\n')
        if (newline >= 0) {
            val line = input.substring(0, newline)
            val rest = input.substring(newline + 1)
                .replace('\n', ' ')
            value = TextFieldValue(
                newValue.text.substring(0, promptStart) + line,
                TextRange(promptStart + line.length)
            )
            submitLine(line, rest)
            return
        }
        // Edición válida en la zona de entrada; el cursor tampoco
        // puede quedar antes del prompt.
        val selection = TextRange(
            maxOf(promptStart, newValue.selection.start),
            maxOf(promptStart, newValue.selection.end)
        )
        value = newValue.copy(selection = selection)
    }

    /** Inicio del cambio entre dos textos (prefijo común). */
    private fun editStart(old: String, new: String): Int {
        val limit = minOf(old.length, new.length)
        var i = 0
        while (i < limit && old[i] == new[i])
            i++
        return i
    }

    private fun submitLine(line: String) {
        submitLine(line, "")
    }

    private fun submitLine(line: String, restAfter: String?) {
        // La línea tecleada ya está en pantalla tras el prompt: se
        // cierra con salto y la zona editable pasa al final (sin
        // prompt hasta que el comando termine o el llamante lo
        // vuelva a mostrar).
        var text = value.text
        // Si el Enter vino del texto (pegado/teclado multilínea),
        // la línea aún no está impresa completa: se reescribe
        // entera tras el prompt.
        text = text.substring(0, promptStart) + line + "\n"
        promptStart = text.length
        promptText = ""
        promptVisible = false
        value = TextFieldValue(text, TextRange(text.length))
        historyIndex = -1
        historyDraft = ""
        val listener = this.listener
        val isCommand = listener != null && listener.onSubmit(line)
        // Resto de un pegado multilínea: queda como entrada nueva.
        // El oyente puede haber impreso salida o mostrado el
        // prompt al enviar: el resto va en la zona editable actual.
        if (restAfter != null && restAfter.isNotEmpty()) {
            val after = value.text
            val updated = after.substring(0, promptStart) +
                    restAfter + after.substring(promptStart)
            value = TextFieldValue(
                updated, TextRange(updated.length)
            )
        }
        if (isCommand && line.trim().isNotEmpty() &&
            (history.isEmpty() || history[history.size - 1] != line)
        ) {
            history.add(line)
            while (history.size > MAX_HISTORY)
                history.removeAt(0)
        }
        scrollToBottom()
    }

    private fun historyStep(direction: Int) {
        // Solo con prompt: con un proceso en marcha la línea es
        // su entrada estándar, no un comando nuevo.
        if (history.isEmpty() || !promptVisible)
            return
        if (historyIndex < 0) {
            if (direction > 0)
                return
            historyDraft = currentInput()
            historyIndex = history.size - 1
        } else {
            historyIndex += direction
            if (historyIndex >= history.size) {
                historyIndex = -1
                replaceInput(historyDraft)
                return
            }
            if (historyIndex < 0)
                historyIndex = 0
        }
        replaceInput(history[historyIndex])
    }

    private fun replaceInput(input: String) {
        val updated = value.text.substring(0, promptStart) + input
        value = TextFieldValue(updated, TextRange(updated.length))
    }

    /**
     * Teclas físicas antes de que las vea el campo: Enter ejecuta,
     * flechas recorren el historial y Ctrl+C/Ctrl+L interrumpen o
     * limpian (Ctrl+C también con selección: no copia, como antes).
     */
    internal fun onPreviewKeyEvent(event: KeyEvent): Boolean {
        if (event.type != KeyEventType.KeyDown)
            return false
        if (event.isCtrlPressed && event.key == Key.C) {
            listener?.onInterrupt()
            return true
        }
        if (event.isCtrlPressed && event.key == Key.L) {
            listener?.onClear()
            return true
        }
        return when (event.key) {
            Key.Enter, Key.NumPadEnter -> {
                submitLine(currentInput())
                true
            }
            Key.DirectionUp -> {
                historyStep(-1)
                true
            }
            Key.DirectionDown -> {
                historyStep(1)
                true
            }
            else -> false
        }
    }

    /** Foco + teclado en pantalla, cursor en la línea de entrada. */
    fun requestFocusAndKeyboard() {
        value = value.copy(
            selection = TextRange(value.text.length)
        )
        // El foco y el teclado los pide el composable, que es
        // quien tiene el FocusRequester ya colocado y el
        // controlador del teclado en pantalla.
        keyboardRequests++
    }

    companion object {
        private const val MAX_HISTORY = 100
        private const val MAX_CHARS = 1000000
    }
}

/**
 * La consola en pantalla: monoespaciada 13sp sobre
 * transparente, texto ajustado al ancho (no cortado) y scroll
 * vertical propio. [hint] se ve solo con la consola vacía.
 */
@Composable
fun TerminalConsole(
    state: TerminalConsoleState,
    hint: String,
    modifier: Modifier = Modifier,
    textColor: Color = org.csploit.android.ui.compose.CSploitTokens.OnSurface
) {
    val keyboard = LocalSoftwareKeyboardController.current

    // Foco + teclado cuando el estado lo pide (tocar la consola,
    // botón de teclado, comando de ejemplo, limpiar...).
    LaunchedEffect(state.keyboardRequests, keyboard) {
        if (state.keyboardRequests > 0) {
            try {
                state.focusRequester.requestFocus()
            } catch (ignored: Exception) {
                // Aún sin colocar en pantalla: el teclado se pide
                // igual y el foco llega con el toque.
            }
            keyboard?.show()
        }
    }

    // Bajar al fondo cuando llega salida y el usuario está abajo.
    // Se espera un fotograma para que el texto nuevo ya esté
    // medido y el máximo del scroll sea el real.
    LaunchedEffect(state.scrollRequests) {
        if (state.scrollRequests > 0) {
            withFrameNanos { }
            state.scrollState.scrollTo(state.scrollState.maxValue)
        }
    }

    // Si el usuario sube a leer, la salida nueva no le arrastra
    // al fondo; al volver abajo se reanuda. Solo cuenta el
    // desplazamiento con el dedo (isScrollInProgress), no el
    // crecimiento del contenido.
    LaunchedEffect(state.scrollState) {
        snapshotFlow {
            state.scrollState.isScrollInProgress to
                    state.scrollState.value
        }.collect { (inProgress, scrollY) ->
            if (inProgress)
                state.followOutput =
                    state.scrollState.maxValue - scrollY <= 48
        }
    }

    val selectionColors = TextSelectionColors(
        handleColor = textColor,
        backgroundColor = textColor.copy(alpha = 0.35f)
    )
    CompositionLocalProvider(
        LocalTextSelectionColors provides selectionColors
    ) {
        Box(
            modifier = modifier
                .verticalScroll(state.scrollState)
                // Teclado solo al tocar, no al desplazar para
                // leer: se observa el toque sin consumirlo, para
                // que el campo siga recibiendo cursor y scroll.
                .pointerInput(state) {
                    awaitPointerEventScope {
                        while (true) {
                            val down = awaitFirstDown(
                                requireUnconsumed = false,
                                pass = PointerEventPass.Initial
                            )
                            val downX = down.position.x
                            val downY = down.position.y
                            val downAt = down.uptimeMillis
                            var up = down
                            var released = false
                            while (!released) {
                                val event = awaitPointerEvent(
                                    PointerEventPass.Initial
                                )
                                val change = event.changes
                                    .firstOrNull { it.id == down.id }
                                    ?: break
                                up = change
                                if (!change.pressed)
                                    released = true
                            }
                            if (released &&
                                up.uptimeMillis - downAt < 300 &&
                                abs(up.position.x - downX) < 24 &&
                                abs(up.position.y - downY) < 24
                            )
                                state.requestFocusAndKeyboard()
                        }
                    }
                }
        ) {
            BasicTextField(
                value = state.value,
                onValueChange = state::onValueChange,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 160.dp)
                    .focusRequester(state.focusRequester)
                    .onPreviewKeyEvent(state::onPreviewKeyEvent)
                    .padding(6.dp),
                textStyle = TextStyle(
                    color = textColor,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 13.sp
                ),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Text,
                    autoCorrectEnabled = false,
                    imeAction = ImeAction.None
                ),
                singleLine = false,
                maxLines = Int.MAX_VALUE,
                cursorBrush = SolidColor(textColor)
            )
            if (state.value.text.isEmpty())
                Text(
                    hint,
                    color = textColor,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(6.dp)
                )
        }
    }
}
