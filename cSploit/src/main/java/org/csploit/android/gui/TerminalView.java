package org.csploit.android.gui;

import android.content.Context;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.AttributeSet;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.inputmethod.InputMethodManager;

import androidx.appcompat.widget.AppCompatEditText;

import java.util.ArrayList;
import java.util.List;

/**
 * Consola de la Terminal integrada: se escribe dentro de la propia
 * terminal, sin campo ni botón aparte. Al tocarla aparece el
 * teclado, el prompt queda visible al final y Enter ejecuta la
 * línea. Flechas arriba/abajo recorren el historial de comandos
 * (teclado físico; en el teclado en pantalla no hay flechas en
 * todos los teclados, ahí el historial no se promete).
 *
 * <p>Todo lo ya impreso es intocable: solo se edita la línea del
 * prompt (desde {@code promptStart} hasta el final). La salida que
 * llega mientras se escribe se inserta antes del prompt,
 * conservando lo tecleado. Sin prompt (comando en marcha) la
 * última línea es la entrada estándar del proceso.</p>
 */
public class TerminalView extends AppCompatEditText {

    /** Recibe cada línea enviada con Enter. */
    public interface OnSubmitListener {
        /**
         * @return true si la línea fue un comando (entra en el
         * historial); false si fue entrada estándar de un proceso
         * (puede ser una contraseña: nunca al historial).
         */
        boolean onSubmit(String line);

        /** Ctrl+C: detener el proceso en marcha. */
        void onInterrupt();

        /** Ctrl+L: limpiar la consola. */
        void onClear();
    }

    private static final int MAX_HISTORY = 100;
    private static final int MAX_CHARS = 1000000;

    private OnSubmitListener listener;
    /** Inicio de la zona editable (tras el prompt). */
    private int promptStart = 0;
    /** Prompt visible actual, o "" con comando en marcha. */
    private String promptText = "";
    private boolean promptVisible = false;
    private boolean internalEdit = false;

    private final List<String> history = new ArrayList<String>();
    private int historyIndex = -1;
    private String historyDraft = "";

    public TerminalView(Context context) {
        super(context);
        init();
    }

    public TerminalView(Context context, AttributeSet attrs) {
        super(context, attrs);
        init();
    }

    public TerminalView(Context context, AttributeSet attrs, int defStyle) {
        super(context, attrs, defStyle);
        init();
    }

    /** Seguir la salida nueva solo si el usuario está abajo. */
    private boolean followOutput = true;

    private void init() {
        // Texto ajustado al ancho (no cortado) y scroll vertical
        // propio a altura completa.
        setHorizontallyScrolling(false);
        setVerticalScrollBarEnabled(true);
        setScrollbarFadingEnabled(false);
        if (android.os.Build.VERSION.SDK_INT >= 29)
            setBreakStrategy(android.graphics.text.LineBreaker.BREAK_STRATEGY_SIMPLE);
        setOnEditorActionListener(new OnEditorActionListener() {
            @Override
            public boolean onEditorAction(android.widget.TextView v,
                                          int actionId,
                                          KeyEvent event) {
                submitLine(currentInput());
                return true;
            }
        });
        addTextChangedListener(new TextWatcher() {
            private int changeStart;
            private int lengthBefore;
            private CharSequence removed;

            @Override
            public void beforeTextChanged(CharSequence s, int start,
                                          int count, int after) {
                changeStart = start;
                lengthBefore = s.length();
                removed = count > 0
                        ? s.subSequence(start, start + count).toString()
                        : "";
            }

            @Override
            public void onTextChanged(CharSequence s, int start,
                                      int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                if (internalEdit)
                    return;
                // Nada de editar lo impreso ni el prompt: se
                // revierte cualquier cambio que lo toque.
                if (changeStart < promptStart) {
                    internalEdit = true;
                    try {
                        int inserted = s.length() - lengthBefore
                                + removed.length();
                        s.replace(changeStart,
                                changeStart + Math.max(0, inserted),
                                removed);
                    } catch (Exception ignored) {
                        // Ante la duda, cursor al final y a seguir.
                    }
                    internalEdit = false;
                    setSelection(s.length());
                    return;
                }
                // Enter dentro del texto (teclado en pantalla en
                // modo multilínea o pegado con saltos): la primera
                // línea se ejecuta como si se hubiera pulsado Enter.
                String input = s.subSequence(promptStart, s.length())
                        .toString();
                int newline = input.indexOf('\n');
                if (newline >= 0) {
                    String line = input.substring(0, newline);
                    String rest = input.substring(newline + 1)
                            .replace('\n', ' ');
                    internalEdit = true;
                    s.replace(promptStart, s.length(), line);
                    internalEdit = false;
                    submitLine(line, rest);
                }
            }
        });
    }

    public void setOnSubmitListener(OnSubmitListener listener) {
        this.listener = listener;
    }

    // ------------------------------------------------------------------
    // Prompt y salida
    // ------------------------------------------------------------------

    /** Muestra el prompt al inicio de la línea de entrada. */
    public void showPrompt(String prompt) {
        followOutput = true;
        String next = prompt == null ? "" : prompt;
        if (promptVisible) {
            setPromptText(next);
            return;
        }
        Editable text = getText();
        if (text == null)
            return;
        internalEdit = true;
        if (promptStart > text.length())
            promptStart = text.length();
        // La línea de entrada puede traer texto tecleado durante el
        // comando: el prompt va delante, sin borrarlo.
        if (promptStart > 0 && text.charAt(promptStart - 1) != '\n') {
            text.insert(promptStart, "\n");
            promptStart++;
        }
        text.insert(promptStart, next);
        promptStart += next.length();
        promptText = next;
        promptVisible = true;
        internalEdit = false;
        trimIfNeeded();
        setSelection(text.length());
        scrollToBottom();
    }

    /** Cambia el prompt visible conservando lo tecleado. */
    public void setPromptText(String prompt) {
        String next = prompt == null ? "" : prompt;
        Editable text = getText();
        if (text == null)
            return;
        int promptBegin = promptStart - promptText.length();
        if (promptBegin < 0 || promptStart > text.length()) {
            showPrompt(next);
            return;
        }
        internalEdit = true;
        text.replace(promptBegin, promptStart, next);
        promptStart = promptBegin + next.length();
        promptText = next;
        promptVisible = true;
        internalEdit = false;
        setSelection(text.length());
    }

    /**
     * Imprime una línea de salida antes del prompt, conservando lo
     * que el usuario esté tecleando.
     */
    public void appendOutputLine(String line) {
        Editable text = getText();
        if (text == null)
            return;
        String out = (line == null ? "" : line) + "\n";
        int insertAt = promptStart - promptText.length();
        if (insertAt < 0 || insertAt > text.length())
            insertAt = text.length();
        internalEdit = true;
        text.insert(insertAt, out);
        promptStart += out.length();
        internalEdit = false;
        trimIfNeeded();
        // El cursor sigue en la línea de entrada.
        setSelection(text.length());
        scrollToBottom();
    }

    /** Pone texto en la línea de entrada (comando de ejemplo). */
    public void setInputText(String input) {
        Editable text = getText();
        if (text == null)
            return;
        internalEdit = true;
        text.replace(promptStart, text.length(),
                input == null ? "" : input);
        internalEdit = false;
        historyIndex = -1;
        setSelection(text.length());
        requestFocusAndKeyboard();
    }

    public String currentInput() {
        Editable text = getText();
        if (text == null || promptStart > text.length())
            return "";
        return text.subSequence(promptStart, text.length()).toString();
    }

    /** Limpia la consola y deja el prompt. */
    public void clearConsole(String prompt) {
        internalEdit = true;
        setText("");
        internalEdit = false;
        promptStart = 0;
        promptText = "";
        promptVisible = false;
        showPrompt(prompt);
    }

    private void trimIfNeeded() {
        Editable text = getText();
        if (text == null || text.length() <= MAX_CHARS)
            return;
        int promptBegin = promptStart - promptText.length();
        int excess = text.length() - MAX_CHARS;
        if (excess >= promptBegin)
            excess = Math.max(0, promptBegin - 1);
        if (excess <= 0)
            return;
        // Cortar por un salto de línea para no partir una línea.
        int cut = excess;
        while (cut < promptBegin && text.charAt(cut) != '\n')
            cut++;
        if (cut < promptBegin)
            cut++;
        internalEdit = true;
        text.delete(0, cut);
        promptStart -= cut;
        internalEdit = false;
    }

    private int maxScrollY() {
        if (getLayout() == null)
            return 0;
        return Math.max(0, getLayout().getLineTop(
                getLayout().getLineCount()) - getHeight()
                + getPaddingBottom());
    }

    private void scrollToBottom() {
        if (!followOutput)
            return;
        post(new Runnable() {
            @Override
            public void run() {
                scrollTo(0, maxScrollY());
            }
        });
    }

    // followOutput se actualiza al tocar/desplazar (onTouchEvent),
    // no en onScrollChanged: al llegar salida nueva el máximo
    // crece y parecería que el usuario subió.

    // ------------------------------------------------------------------
    // Entrada: Enter, historial, Ctrl+C/L, teclado al tocar
    // ------------------------------------------------------------------

    private void submitLine(String line) {
        submitLine(line, "");
    }

    private void submitLine(String line, String restAfter) {
        // La línea tecleada ya está en pantalla tras el prompt: se
        // cierra con salto y la zona editable pasa al final (sin
        // prompt hasta que el comando termine o el llamante lo
        // vuelva a mostrar).
        Editable text = getText();
        internalEdit = true;
        if (text != null) {
            // Si el Enter vino del watcher, la línea aún no está
            // impresa completa: se reescribe entera tras el prompt.
            text.replace(promptStart, text.length(), line);
            text.append('\n');
            promptStart = text.length();
        }
        promptText = "";
        promptVisible = false;
        internalEdit = false;
        historyIndex = -1;
        historyDraft = "";
        boolean isCommand = listener != null
                && listener.onSubmit(line);
        // Resto de un pegado multilínea: queda como entrada nueva.
        Editable after = getText();
        if (after != null && restAfter != null
                && restAfter.length() > 0) {
            internalEdit = true;
            after.insert(promptStart, restAfter);
            internalEdit = false;
            setSelection(after.length());
        }
        if (isCommand && line.trim().length() > 0
                && (history.isEmpty() || !history.get(
                        history.size() - 1).equals(line))) {
            history.add(line);
            while (history.size() > MAX_HISTORY)
                history.remove(0);
        }
        scrollToBottom();
    }

    private void historyStep(int direction) {
        // Solo con prompt: con un proceso en marcha la línea es
        // su entrada estándar, no un comando nuevo.
        if (history.isEmpty() || !promptVisible)
            return;
        if (historyIndex < 0) {
            if (direction > 0)
                return;
            historyDraft = currentInput();
            historyIndex = history.size() - 1;
        } else {
            historyIndex += direction;
            if (historyIndex >= history.size()) {
                historyIndex = -1;
                replaceInput(historyDraft);
                return;
            }
            if (historyIndex < 0)
                historyIndex = 0;
        }
        replaceInput(history.get(historyIndex));
    }

    private void replaceInput(String input) {
        Editable text = getText();
        if (text == null)
            return;
        internalEdit = true;
        text.replace(promptStart, text.length(), input);
        internalEdit = false;
        setSelection(text.length());
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        if (event.isCtrlPressed() && keyCode == KeyEvent.KEYCODE_C) {
            if (listener != null)
                listener.onInterrupt();
            return true;
        }
        if (event.isCtrlPressed() && keyCode == KeyEvent.KEYCODE_L) {
            if (listener != null)
                listener.onClear();
            return true;
        }
        switch (keyCode) {
            case KeyEvent.KEYCODE_ENTER:
            case KeyEvent.KEYCODE_NUMPAD_ENTER:
                submitLine(currentInput());
                return true;
            case KeyEvent.KEYCODE_DPAD_UP:
                historyStep(-1);
                return true;
            case KeyEvent.KEYCODE_DPAD_DOWN:
                historyStep(1);
                return true;
            default:
                return super.onKeyDown(keyCode, event);
        }
    }

    @Override
    protected void onSelectionChanged(int selStart, int selEnd) {
        super.onSelectionChanged(selStart, selEnd);
        // El cursor nunca entra en lo impreso ni en el prompt.
        if (selStart < promptStart && getText() != null
                && promptStart <= getText().length()) {
            post(new Runnable() {
                @Override
                public void run() {
                    if (getSelectionStart() < promptStart)
                        setSelection(promptStart);
                }
            });
        }
    }

    private float touchDownX;
    private float touchDownY;
    private long touchDownAt;

    @Override
    public boolean onTouchEvent(MotionEvent event) {
        // La consola se desplaza por dentro; la página, fuera.
        if (getParent() != null)
            getParent().requestDisallowInterceptTouchEvent(true);
        if (event.getAction() == MotionEvent.ACTION_DOWN) {
            touchDownX = event.getX();
            touchDownY = event.getY();
            touchDownAt = event.getEventTime();
        }
        boolean handled = super.onTouchEvent(event);
        if (event.getAction() == MotionEvent.ACTION_MOVE
                || event.getAction() == MotionEvent.ACTION_UP) {
            // Si el usuario sube a leer, la salida nueva no le
            // arrastra al fondo; al volver abajo se reanuda.
            final int max = maxScrollY();
            post(new Runnable() {
                @Override
                public void run() {
                    followOutput = maxScrollY() - getScrollY() <= 48;
                }
            });
        }
        // Teclado solo al tocar, no al desplazar para leer.
        if (event.getAction() == MotionEvent.ACTION_UP
                && event.getEventTime() - touchDownAt < 300
                && Math.abs(event.getX() - touchDownX) < 24
                && Math.abs(event.getY() - touchDownY) < 24)
            requestFocusAndKeyboard();
        return handled;
    }

    /** Foco + teclado en pantalla, cursor en la línea de entrada. */
    public void requestFocusAndKeyboard() {
        requestFocus();
        Editable text = getText();
        if (text != null)
            setSelection(text.length());
        InputMethodManager imm = (InputMethodManager) getContext()
                .getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null)
            imm.showSoftInput(this, InputMethodManager.SHOW_IMPLICIT);
    }
}
