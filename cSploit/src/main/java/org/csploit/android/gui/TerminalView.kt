package org.csploit.android.gui

import android.content.Context
import android.text.Editable
import android.text.TextWatcher
import android.util.AttributeSet
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.inputmethod.InputMethodManager

import androidx.appcompat.widget.AppCompatEditText

import java.util.ArrayList

/**
 * Consola de la Terminal integrada: se escribe dentro de la propia
 * terminal, sin campo ni botón aparte. Al tocarla aparece el
 * teclado, el prompt queda visible al final y Enter ejecuta la
 * línea. Flechas arriba/abajo recorren el historial de comandos
 * (teclado físico; en el teclado en pantalla no hay flechas en
 * todos los teclados, ahí el historial no se promete).
 *
 * Todo lo ya impreso es intocable: solo se edita la línea del
 * prompt (desde `promptStart` hasta el final). La salida que
 * llega mientras se escribe se inserta antes del prompt,
 * conservando lo tecleado. Sin prompt (comando en marcha) la
 * última línea es la entrada estándar del proceso.
 */
open class TerminalView : AppCompatEditText {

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

    /** Inicio de la zona editable (tras el prompt). */
    private var promptStart = 0

    /** Prompt visible actual, o "" con comando en marcha. */
    private var promptText = ""
    private var promptVisible = false
    private var internalEdit = false

    private val history: MutableList<String> = ArrayList()
    private var historyIndex = -1
    private var historyDraft = ""

    /** Seguir la salida nueva solo si el usuario está abajo. */
    private var followOutput = true

    constructor(context: Context) : super(context) {
        init()
    }

    constructor(context: Context, attrs: AttributeSet?) :
            super(context, attrs) {
        init()
    }

    constructor(
        context: Context, attrs: AttributeSet?,
        defStyle: Int
    ) : super(context, attrs, defStyle) {
        init()
    }

    private fun init() {
        // Texto ajustado al ancho (no cortado) y scroll vertical
        // propio a altura completa.
        setHorizontallyScrolling(false)
        isVerticalScrollBarEnabled = true
        isScrollbarFadingEnabled = false
        if (android.os.Build.VERSION.SDK_INT >= 29)
            breakStrategy =
                android.graphics.text.LineBreaker.BREAK_STRATEGY_SIMPLE
        setOnEditorActionListener { _, _, _ ->
            submitLine(currentInput())
            true
        }
        addTextChangedListener(object : TextWatcher {
            private var changeStart = 0
            private var lengthBefore = 0
            private var removed: CharSequence = ""

            override fun beforeTextChanged(
                s: CharSequence, start: Int,
                count: Int, after: Int
            ) {
                changeStart = start
                lengthBefore = s.length
                removed = if (count > 0)
                    s.subSequence(start, start + count).toString()
                else
                    ""
            }

            override fun onTextChanged(
                s: CharSequence, start: Int,
                before: Int, count: Int
            ) {
            }

            override fun afterTextChanged(s: Editable) {
                if (internalEdit)
                    return
                // Nada de editar lo impreso ni el prompt: se
                // revierte cualquier cambio que lo toque.
                if (changeStart < promptStart) {
                    internalEdit = true
                    try {
                        val inserted = s.length - lengthBefore +
                                removed.length
                        s.replace(
                            changeStart,
                            changeStart + Math.max(0, inserted),
                            removed
                        )
                    } catch (ignored: Exception) {
                        // Ante la duda, cursor al final y a seguir.
                    }
                    internalEdit = false
                    setSelection(s.length)
                    return
                }
                // Enter dentro del texto (teclado en pantalla en
                // modo multilínea o pegado con saltos): la primera
                // línea se ejecuta como si se hubiera pulsado Enter.
                val input = s.subSequence(promptStart, s.length)
                    .toString()
                val newline = input.indexOf('\n')
                if (newline >= 0) {
                    val line = input.substring(0, newline)
                    val rest = input.substring(newline + 1)
                        .replace('\n', ' ')
                    internalEdit = true
                    s.replace(promptStart, s.length, line)
                    internalEdit = false
                    submitLine(line, rest)
                }
            }
        })
    }

    open fun setOnSubmitListener(listener: OnSubmitListener?) {
        this.listener = listener
    }

    // ------------------------------------------------------------------
    // Prompt y salida
    // ------------------------------------------------------------------

    /** Muestra el prompt al inicio de la línea de entrada. */
    open fun showPrompt(prompt: String?) {
        followOutput = true
        val next = prompt ?: ""
        if (promptVisible) {
            setPromptText(next)
            return
        }
        val editable: Editable? = text
        if (editable == null)
            return
        internalEdit = true
        if (promptStart > editable.length)
            promptStart = editable.length
        // La línea de entrada puede traer texto tecleado durante el
        // comando: el prompt va delante, sin borrarlo.
        if (promptStart > 0 && editable[promptStart - 1] != '\n') {
            editable.insert(promptStart, "\n")
            promptStart++
        }
        editable.insert(promptStart, next)
        promptStart += next.length
        promptText = next
        promptVisible = true
        internalEdit = false
        trimIfNeeded()
        setSelection(editable.length)
        scrollToBottom()
    }

    /** Cambia el prompt visible conservando lo tecleado. */
    open fun setPromptText(prompt: String?) {
        val next = prompt ?: ""
        val editable: Editable? = text
        if (editable == null)
            return
        val promptBegin = promptStart - promptText.length
        if (promptBegin < 0 || promptStart > editable.length) {
            showPrompt(next)
            return
        }
        internalEdit = true
        editable.replace(promptBegin, promptStart, next)
        promptStart = promptBegin + next.length
        promptText = next
        promptVisible = true
        internalEdit = false
        setSelection(editable.length)
    }

    /**
     * Imprime una línea de salida antes del prompt, conservando lo
     * que el usuario esté tecleando.
     */
    open fun appendOutputLine(line: String?) {
        val editable: Editable? = text
        if (editable == null)
            return
        val out = (line ?: "") + "\n"
        var insertAt = promptStart - promptText.length
        if (insertAt < 0 || insertAt > editable.length)
            insertAt = editable.length
        internalEdit = true
        editable.insert(insertAt, out)
        promptStart += out.length
        internalEdit = false
        trimIfNeeded()
        // El cursor sigue en la línea de entrada.
        setSelection(editable.length)
        scrollToBottom()
    }

    /** Pone texto en la línea de entrada (comando de ejemplo). */
    open fun setInputText(input: String?) {
        val editable: Editable? = text
        if (editable == null)
            return
        internalEdit = true
        editable.replace(
            promptStart, editable.length,
            input ?: ""
        )
        internalEdit = false
        historyIndex = -1
        setSelection(editable.length)
        requestFocusAndKeyboard()
    }

    open fun currentInput(): String {
        val editable: Editable? = text
        if (editable == null || promptStart > editable.length)
            return ""
        return editable.subSequence(promptStart, editable.length)
            .toString()
    }

    /** Limpia la consola y deja el prompt. */
    open fun clearConsole(prompt: String?) {
        internalEdit = true
        setText("")
        internalEdit = false
        promptStart = 0
        promptText = ""
        promptVisible = false
        showPrompt(prompt)
    }

    private fun trimIfNeeded() {
        val editable: Editable? = text
        if (editable == null || editable.length <= MAX_CHARS)
            return
        val promptBegin = promptStart - promptText.length
        var excess = editable.length - MAX_CHARS
        if (excess >= promptBegin)
            excess = Math.max(0, promptBegin - 1)
        if (excess <= 0)
            return
        // Cortar por un salto de línea para no partir una línea.
        var cut = excess
        while (cut < promptBegin && editable[cut] != '\n')
            cut++
        if (cut < promptBegin)
            cut++
        internalEdit = true
        editable.delete(0, cut)
        promptStart -= cut
        internalEdit = false
    }

    private fun maxScrollY(): Int {
        val layout = layout ?: return 0
        return Math.max(
            0, layout.getLineTop(
                layout.lineCount
            ) - height + paddingBottom
        )
    }

    private fun scrollToBottom() {
        if (!followOutput)
            return
        post { scrollTo(0, maxScrollY()) }
    }

    // followOutput se actualiza al tocar/desplazar (onTouchEvent),
    // no en onScrollChanged: al llegar salida nueva el máximo
    // crece y parecería que el usuario subió.

    // ------------------------------------------------------------------
    // Entrada: Enter, historial, Ctrl+C/L, teclado al tocar
    // ------------------------------------------------------------------

    private fun submitLine(line: String) {
        submitLine(line, "")
    }

    private fun submitLine(line: String, restAfter: String?) {
        // La línea tecleada ya está en pantalla tras el prompt: se
        // cierra con salto y la zona editable pasa al final (sin
        // prompt hasta que el comando termine o el llamante lo
        // vuelva a mostrar).
        val editable: Editable? = text
        internalEdit = true
        if (editable != null) {
            // Si el Enter vino del watcher, la línea aún no está
            // impresa completa: se reescribe entera tras el prompt.
            editable.replace(promptStart, editable.length, line)
            editable.append('\n')
            promptStart = editable.length
        }
        promptText = ""
        promptVisible = false
        internalEdit = false
        historyIndex = -1
        historyDraft = ""
        val listener = this.listener
        val isCommand = listener != null && listener.onSubmit(line)
        // Resto de un pegado multilínea: queda como entrada nueva.
        val after: Editable? = text
        if (after != null && restAfter != null &&
            restAfter.isNotEmpty()
        ) {
            internalEdit = true
            after.insert(promptStart, restAfter)
            internalEdit = false
            setSelection(after.length)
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
        val editable: Editable? = text
        if (editable == null)
            return
        internalEdit = true
        editable.replace(promptStart, editable.length, input)
        internalEdit = false
        setSelection(editable.length)
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        if (event.isCtrlPressed && keyCode == KeyEvent.KEYCODE_C) {
            listener?.onInterrupt()
            return true
        }
        if (event.isCtrlPressed && keyCode == KeyEvent.KEYCODE_L) {
            listener?.onClear()
            return true
        }
        return when (keyCode) {
            KeyEvent.KEYCODE_ENTER,
            KeyEvent.KEYCODE_NUMPAD_ENTER -> {
                submitLine(currentInput())
                true
            }
            KeyEvent.KEYCODE_DPAD_UP -> {
                historyStep(-1)
                true
            }
            KeyEvent.KEYCODE_DPAD_DOWN -> {
                historyStep(1)
                true
            }
            else -> super.onKeyDown(keyCode, event)
        }
    }

    protected override fun onSelectionChanged(selStart: Int, selEnd: Int) {
        super.onSelectionChanged(selStart, selEnd)
        // El cursor nunca entra en lo impreso ni en el prompt.
        val editable: Editable? = text
        if (selStart < promptStart && editable != null &&
            promptStart <= editable.length
        ) {
            post {
                if (selectionStart < promptStart)
                    setSelection(promptStart)
            }
        }
    }

    private var touchDownX = 0f
    private var touchDownY = 0f
    private var touchDownAt = 0L

    override fun onTouchEvent(event: MotionEvent): Boolean {
        // La consola se desplaza por dentro; la página, fuera.
        parent?.requestDisallowInterceptTouchEvent(true)
        if (event.action == MotionEvent.ACTION_DOWN) {
            touchDownX = event.x
            touchDownY = event.y
            touchDownAt = event.eventTime
        }
        val handled = super.onTouchEvent(event)
        if (event.action == MotionEvent.ACTION_MOVE ||
            event.action == MotionEvent.ACTION_UP
        ) {
            // Si el usuario sube a leer, la salida nueva no le
            // arrastra al fondo; al volver abajo se reanuda.
            post {
                followOutput = maxScrollY() - scrollY <= 48
            }
        }
        // Teclado solo al tocar, no al desplazar para leer.
        if (event.action == MotionEvent.ACTION_UP &&
            event.eventTime - touchDownAt < 300 &&
            Math.abs(event.x - touchDownX) < 24 &&
            Math.abs(event.y - touchDownY) < 24
        )
            requestFocusAndKeyboard()
        return handled
    }

    /** Foco + teclado en pantalla, cursor en la línea de entrada. */
    open fun requestFocusAndKeyboard() {
        requestFocus()
        val editable: Editable? = text
        if (editable != null)
            setSelection(editable.length)
        val imm = context
            .getSystemService(Context.INPUT_METHOD_SERVICE)
                as InputMethodManager?
        imm?.showSoftInput(this, InputMethodManager.SHOW_IMPLICIT)
    }

    companion object {
        private const val MAX_HISTORY = 100
        private const val MAX_CHARS = 1000000
    }
}
