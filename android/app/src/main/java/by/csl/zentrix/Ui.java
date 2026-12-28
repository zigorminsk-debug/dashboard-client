package by.csl.zentrix;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;

/**
 * Оформление как у панели монитора: тёмная палитра и акцентный зелёный из
 * internal/admin/web/app.css (:root), скругления 8–10 px, карточки на фоне.
 */
final class Ui {
    static final int BG = 0xFF0D141D, BG2 = 0xFF121B26, CARD = 0xFF16212E, CARD2 = 0xFF1B2837,
            LINE = 0xFF253446, TEXT = 0xFFE3EBF3, MUTED = 0xFF8A9BB0, ACCENT = 0xFF2EE8A5,
            ACCENT2 = 0xFF1FBF86, ON_ACCENT = 0xFF062A1D, OK = 0xFF22B366, WARN = 0xFFE8A317,
            ERR = 0xFFE5484D;

    private Ui() {
    }

    static int dp(Context c, float v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, c.getResources().getDisplayMetrics()));
    }

    static GradientDrawable round(Context c, int fill, int stroke, float radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(c, radiusDp));
        if (stroke != 0) g.setStroke(dp(c, 1), stroke);
        return g;
    }

    static TextView text(Context c, String s, float sp, int color, boolean bold) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color);
        t.setLineSpacing(0, 1.15f);
        if (bold) t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        return t;
    }

    static LinearLayout.LayoutParams wrap(Context c, int topDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(c, topDp);
        return lp;
    }

    /** Карточка панели: фон --card, рамка --line, радиус 10. */
    static LinearLayout card(Context c, LinearLayout parent, String title) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setBackground(round(c, CARD, LINE, 10));
        int p = dp(c, 14);
        l.setPadding(p, p, p, p);
        parent.addView(l, wrap(c, 12));
        if (title != null) l.addView(text(c, title, 16, TEXT, true));
        return l;
    }

    /** Кнопка: primary — зелёная как .btn.primary, danger — красная рамка, иначе — серая. */
    static Button button(Context c, LinearLayout parent, String s, int kind, View.OnClickListener l) {
        Button b = new Button(c);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        b.setStateListAnimator(null);
        int fill = kind == 1 ? ACCENT : CARD2, stroke = kind == 1 ? 0 : kind == 2 ? ERR : LINE;
        b.setTextColor(kind == 1 ? ON_ACCENT : kind == 2 ? ERR : TEXT);
        if (kind == 1) b.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), round(c, fill, stroke, 8), null));
        b.setMinHeight(dp(c, 44));
        b.setOnClickListener(l);
        parent.addView(b, wrap(c, 8));
        return b;
    }

    static final int PLAIN = 0, PRIMARY = 1, DANGER = 2;

    static EditText edit(Context c, LinearLayout parent, String label, String hint, int inputType) {
        parent.addView(text(c, label, 13, MUTED, false), wrap(c, 10));
        EditText e = new EditText(c);
        e.setHint(hint);
        e.setHintTextColor(0xFF5C6B7D);
        e.setTextColor(TEXT);
        e.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        e.setInputType(inputType);
        e.setSingleLine((inputType & InputType.TYPE_TEXT_FLAG_MULTI_LINE) == 0);
        e.setBackground(round(c, CARD2, LINE, 8));
        int p = dp(c, 10);
        e.setPadding(p, p, p, p);
        e.setGravity(Gravity.CENTER_VERTICAL);
        parent.addView(e, wrap(c, 4));
        return e;
    }

    static Switch toggle(Context c, LinearLayout parent, String s) {
        Switch w = new Switch(c);
        w.setText(s);
        w.setTextColor(TEXT);
        w.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        int[][] st = {{android.R.attr.state_checked}, {}};
        w.setThumbTintList(new ColorStateList(st, new int[]{ACCENT, 0xFFB8C4D2}));
        w.setTrackTintList(new ColorStateList(st, new int[]{ACCENT2, LINE}));
        parent.addView(w, wrap(c, 10));
        return w;
    }

    /**
     * Android 15 (targetSdk 35) рисует окно под системными панелями:
     * отступы под строку состояния, навигацию и клавиатуру.
     */
    static void insets(View root) {
        root.setOnApplyWindowInsetsListener((v, in) -> {
            int l, t, r, b;
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets i = in.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.ime()
                        | WindowInsets.Type.displayCutout());
                l = i.left;
                t = i.top;
                r = i.right;
                b = i.bottom;
            } else {
                l = in.getSystemWindowInsetLeft();
                t = in.getSystemWindowInsetTop();
                r = in.getSystemWindowInsetRight();
                b = in.getSystemWindowInsetBottom();
            }
            v.setPadding(l, t, r, b);
            return in;
        });
    }
}
