package by.csl.zentrix;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.InputType;
import android.text.TextUtils;
import android.view.View;
import android.webkit.CookieManager;
import android.webkit.WebStorage;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.text.DateFormat;
import java.util.Date;

/**
 * Настройки приложения в оформлении панели: сервер (строка подключения
 * рабочего места), туннель WireGuard, пуши. Сохранённый ключ доступа на
 * экран не выводится — его можно только заменить или забыть.
 */
public final class SetupActivity extends Activity {
    private static final int RQ_WG = 1, RQ_NOTIFY = 3;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private EditText conn, tunnel, minutes, pushUrl, word;
    private Switch watch;
    private TextView connInfo, wgInfo, pushInfo;
    private Button bWgPerm, bWgInstall, bNotify, bListener;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().setStatusBarColor(Ui.BG);
        getWindow().setNavigationBarColor(Ui.BG);
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(Ui.BG);
        sv.setFillViewport(true);
        Ui.insets(sv);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int p = Ui.dp(this, 14);
        root.setPadding(p, p, p, Ui.dp(this, 28));
        sv.addView(root);

        root.addView(Ui.text(this, "Настройки приложения", 22, Ui.TEXT, true));
        root.addView(Ui.text(this, "Zentrix CSL для Android " + BuildConfig.VERSION_NAME
                + " · панель монитора через ваш WireGuard", 13, Ui.MUTED, false), Ui.wrap(this, 2));

        // --- сервер
        LinearLayout c1 = Ui.card(this, root, "Сервер мониторинга");
        c1.addView(Ui.text(this, "На сервере: Настройки → «Сервер и рабочие места» → включите подключение рабочих мест "
                + "и нажмите «Добавить рабочее место» (права «Просмотр» или «Полные»). Скопируйте строку nmsrv://… "
                + "и вставьте сюда — в ней ключ доступа и отпечаток сертификата сервера.", 13, Ui.MUTED, false), Ui.wrap(this, 6));
        conn = Ui.edit(this, c1, "Строка подключения", "nmsrv://адрес:8766/?t=…&fp=…",
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        Ui.button(this, c1, "Вставить из буфера обмена", Ui.PLAIN, v -> paste());
        connInfo = Ui.text(this, "", 13, Ui.MUTED, false);
        c1.addView(connInfo, Ui.wrap(this, 8));

        // --- WireGuard
        LinearLayout c2 = Ui.card(this, root, "WireGuard");
        c2.addView(Ui.text(this, "Приложение пользуется вашим туннелем в приложении WireGuard: включает его, "
                + "когда нужна панель или пришёл пуш, и выключает через заданное время. Ключи WireGuard приложение не видит.",
                13, Ui.MUTED, false), Ui.wrap(this, 6));
        wgInfo = Ui.text(this, "", 14, Ui.TEXT, false);
        c2.addView(wgInfo, Ui.wrap(this, 8));
        tunnel = Ui.edit(this, c2, "Имя туннеля — как в списке WireGuard", "например, office",
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        minutes = Ui.edit(this, c2, "Выключать туннель через, мин (0 — не выключать)", "15", InputType.TYPE_CLASS_NUMBER);
        c2.addView(Ui.text(this, "Таймер действует, только если туннель включило это приложение, и отодвигается, "
                + "пока вы пользуетесь панелью. Включённый вами вручную туннель приложение не выключает.", 12, Ui.MUTED, false), Ui.wrap(this, 4));
        bWgInstall = Ui.button(this, c2, "Установить WireGuard", Ui.PRIMARY, v -> installWg());
        bWgPerm = Ui.button(this, c2, "Разрешить управлять туннелями WireGuard", Ui.PRIMARY,
                v -> requestPermissions(new String[]{Wg.PERM}, RQ_WG));
        c2.addView(Ui.text(this, "В самом WireGuard: ⋮ → Настройки → включите «Разрешить управление через внешние приложения». "
                + "Без этого WireGuard молча игнорирует команды.", 12, Ui.WARN, false), Ui.wrap(this, 8));
        Ui.button(this, c2, "Открыть WireGuard", Ui.PLAIN, v -> {
            Intent i = Wg.launch(this);
            if (i != null) startActivity(i);
            else installWg();
        });
        Ui.button(this, c2, "Проверить: включить туннель", Ui.PLAIN, v -> testUp());

        // --- пуши
        LinearLayout c3 = Ui.card(this, root, "Пуши");
        c3.addView(Ui.text(this, "Пуш с ошибкой сервера приходит в браузер (страница телефона /m/). Приложение замечает его "
                + "и сразу включает WireGuard — к нажатию на уведомление сеть монитора уже доступна.", 13, Ui.MUTED, false), Ui.wrap(this, 6));
        watch = Ui.toggle(this, c3, "Включать WireGuard при пуше Zentrix CSL");
        pushInfo = Ui.text(this, "", 13, Ui.MUTED, false);
        c3.addView(pushInfo, Ui.wrap(this, 6));
        bListener = Ui.button(this, c3, "Дать доступ к уведомлениям", Ui.PRIMARY, v -> {
            try {
                startActivity(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS));
            } catch (ActivityNotFoundException ignored) {
            }
        });
        bNotify = Ui.button(this, c3, "Разрешить уведомления приложения", Ui.PLAIN, v -> {
            if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, RQ_NOTIFY);
        });
        pushUrl = Ui.edit(this, c3, "Адрес страницы телефона /m/ — если пуши идут через другой адрес (relay)",
                "https://адрес:8767/m/", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        word = Ui.edit(this, c3, "Слово в тексте пуша (необязательно, от 3 букв)", "",
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);

        Ui.button(this, root, "Сохранить и открыть панель", Ui.PRIMARY, v -> {
            if (save()) {
                startActivity(new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP));
                finish();
            }
        }).setMinHeight(Ui.dp(this, 52));
        Ui.button(this, root, "Забыть сервер", Ui.DANGER, v -> forget());
        root.addView(Ui.text(this, "Данные приложения не попадают в резервные копии и при переносе на новый телефон. "
                + "Подробнее — android/README.md в репозитории.", 12, Ui.MUTED, false), Ui.wrap(this, 14));

        setContentView(sv);
        tunnel.setText(Store.tunnel(this));
        minutes.setText(String.valueOf(Store.minutes(this)));
        pushUrl.setText(Store.pushUrl(this));
        word.setText(Store.word(this));
        watch.setChecked(Store.watch(this));
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    @Override
    public void onRequestPermissionsResult(int rq, String[] perms, int[] res) {
        super.onRequestPermissionsResult(rq, perms, res);
        refresh();
    }

    private void refresh() {
        Conn c = Store.conn(this);
        if (c != null) {
            connInfo.setTextColor(Ui.OK);
            connInfo.setText("✓ Сохранён сервер " + c.host + ":" + c.port + ", сертификат " + c.fp.substring(0, 16)
                    + "…\nЧтобы заменить — вставьте новую строку.");
        } else {
            connInfo.setTextColor(Ui.WARN);
            connInfo.setText("Сервер ещё не задан.");
        }

        boolean inst = Wg.installed(this), perm = Wg.permitted(this), vpn = Wg.vpnActive(this);
        StringBuilder sb = new StringBuilder();
        sb.append(inst ? "✓ WireGuard установлен" : "✗ WireGuard не установлен").append('\n');
        if (inst) sb.append(perm ? "✓ Управлять туннелями разрешено" : "✗ Нет разрешения управлять туннелями").append('\n');
        sb.append(vpn ? "● VPN сейчас включён" : "○ VPN сейчас выключен");
        wgInfo.setText(sb);
        bWgInstall.setVisibility(inst ? View.GONE : View.VISIBLE);
        bWgPerm.setVisibility(inst && !perm ? View.VISIBLE : View.GONE);

        boolean listener = listenerEnabled();
        boolean notify = Build.VERSION.SDK_INT < 33
                || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
        StringBuilder ps = new StringBuilder();
        ps.append(listener ? "✓ Доступ к уведомлениям есть" : "✗ Нет доступа к уведомлениям — по пушу туннель не включится");
        if (!notify) ps.append("\n✗ Уведомления приложения запрещены — не будет «WireGuard включён, открыть тревоги»");
        long last = Store.last(this);
        if (last > 0) ps.append("\nПоследний пуш: ").append(DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(new Date(last)));
        pushInfo.setText(ps);
        bListener.setVisibility(listener ? View.GONE : View.VISIBLE);
        bNotify.setVisibility(notify ? View.GONE : View.VISIBLE);
    }

    private boolean listenerEnabled() {
        String flat = Settings.Secure.getString(getContentResolver(), "enabled_notification_listeners");
        if (TextUtils.isEmpty(flat)) return false;
        ComponentName me = new ComponentName(this, PushWatcher.class);
        for (String s : flat.split(":")) {
            ComponentName cn = ComponentName.unflattenFromString(s);
            if (me.equals(cn)) return true;
        }
        return false;
    }

    private void paste() {
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        ClipData d = cm == null ? null : cm.getPrimaryClip();
        if (d == null || d.getItemCount() == 0) {
            Toast.makeText(this, "Буфер обмена пуст", Toast.LENGTH_SHORT).show();
            return;
        }
        CharSequence t = d.getItemAt(0).coerceToText(this);
        conn.setText(t == null ? "" : t.toString().trim());
    }

    /** Проверка полей и сохранение; false — ошибка показана пользователю. */
    private boolean save() {
        String s = conn.getText().toString().trim();
        if (!s.isEmpty()) {
            if (s.length() > Store.MAX_CONN) {
                error("Слишком длинная строка подключения");
                return false;
            }
            try {
                Conn.parse(s);
                Store.saveConn(this, s);
                conn.setText("");
                CookieManager.getInstance().removeAllCookies(null); // вход прежним ключом больше не нужен
            } catch (IllegalArgumentException e) {
                error(e.getMessage());
                return false;
            } catch (Exception e) {
                error("Не удалось зашифровать и сохранить: " + e);
                return false;
            }
        } else if (Store.conn(this) == null) {
            error("Вставьте строку подключения рабочего места");
            return false;
        }
        String t = tunnel.getText().toString().trim();
        if (!t.isEmpty() && !t.matches("[a-zA-Z0-9_=+.-]{1,15}")) {
            error("Имя туннеля WireGuard — латиница, цифры и _=+.- , до 15 символов, как в списке WireGuard");
            return false;
        }
        Store.setTunnel(this, t);
        int m;
        try {
            m = Integer.parseInt(minutes.getText().toString().trim());
        } catch (NumberFormatException e) {
            m = 15;
        }
        Store.setMinutes(this, m);
        String pu = pushUrl.getText().toString().trim();
        if (!pu.isEmpty() && !pu.startsWith("https://")) {
            error("Адрес страницы телефона должен начинаться с https://");
            return false;
        }
        Store.setPushUrl(this, pu);
        Store.setWord(this, word.getText().toString());
        Store.setWatch(this, watch.isChecked());
        refresh();
        return true;
    }

    private void forget() {
        new AlertDialog.Builder(this)
                .setTitle("Забыть сервер?")
                .setMessage("Строка подключения (ключ доступа), вход в панель и её данные на телефоне будут удалены.")
                .setPositiveButton("Удалить", (d, w) -> {
                    Store.deleteConn(this);
                    CookieManager.getInstance().removeAllCookies(null);
                    WebStorage.getInstance().deleteAllData();
                    refresh();
                })
                .setNegativeButton("Отмена", null)
                .show();
    }

    private void testUp() {
        if (!save()) return;
        if (Wg.vpnActive(this)) {
            Toast.makeText(this, "VPN уже включён", Toast.LENGTH_SHORT).show();
            return;
        }
        if (!Wg.up(this, false)) {
            error(!Wg.installed(this) ? "WireGuard не установлен" : !Wg.permitted(this)
                    ? "Сначала разрешите управлять туннелями WireGuard" : "Укажите имя туннеля");
            return;
        }
        Toast.makeText(this, "Команда отправлена в WireGuard…", Toast.LENGTH_SHORT).show();
        ui.postDelayed(() -> {
            if (isDestroyed()) return;
            refresh();
            if (Wg.vpnActive(this)) {
                Toast.makeText(this, "✓ Туннель включён", Toast.LENGTH_LONG).show();
            } else {
                error("Туннель не включился. В WireGuard: ⋮ → Настройки → «Разрешить управление через внешние приложения», и проверьте имя туннеля.");
            }
        }, 6000);
    }

    private void installWg() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=" + Wg.PKG)));
        } catch (ActivityNotFoundException e) {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://play.google.com/store/apps/details?id=" + Wg.PKG)));
        }
    }

    private void error(String msg) {
        new AlertDialog.Builder(this).setMessage(msg).setPositiveButton("OK", null).show();
    }
}
