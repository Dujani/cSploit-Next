package org.csploit.android.gui.dialogs;

import android.content.Context;
import android.util.TypedValue;
import android.view.View;
import android.widget.ScrollView;
import android.widget.TextView;

/**
 * Mensaje de diálogo desplazable y con altura acotada.
 *
 * <p>Con {@code AlertDialog.setMessage} un texto enorme (la
 * lista de componentes compatibles/no compatibles puede pasar
 * de cuarenta líneas con motivos) hacía el diálogo más alto
 * que la pantalla y los botones SI/NO quedaban fuera o sin
 * responder. Aquí el mensaje va en un {@link ScrollView} que
 * nunca pasa del 60 % del alto de pantalla: título y botones
 * siempre visibles y pulsables, y el texto completo se lee
 * desplazando.</p>
 */
final class DialogMessages {

  private DialogMessages() {
  }

  static View scrollable(Context context, CharSequence message) {
    final int maxHeight = Math.max(1, (int) (context
            .getResources().getDisplayMetrics().heightPixels
            * 0.6f));
    ScrollView scroll = new ScrollView(context) {
      @Override
      protected void onMeasure(int widthMeasureSpec,
                               int heightMeasureSpec) {
        int capped = MeasureSpec.makeMeasureSpec(maxHeight,
                MeasureSpec.AT_MOST);
        super.onMeasure(widthMeasureSpec, capped);
      }
    };
    TextView text = new TextView(context);
    text.setText(message);
    // Mismo aspecto que el mensaje estándar de AlertDialog.
    TypedValue appearance = new TypedValue();
    if (context.getTheme().resolveAttribute(
            android.R.attr.textAppearanceMedium, appearance, true)
            && appearance.resourceId != 0)
      text.setTextAppearance(context, appearance.resourceId);
    int padding = Math.round(24f * context.getResources()
            .getDisplayMetrics().density);
    text.setPadding(padding, padding / 2, padding, padding / 2);
    scroll.addView(text);
    scroll.setFillViewport(true);
    return scroll;
  }
}
