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
import android.graphics.Typeface;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.text.InputType;
import android.text.TextUtils;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import com.wireguard.android.backend.Tunnel;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.DateFormat;
import java.util.Date;

/**
 * Главный экран: адрес страницы тревог, конфиг WireGuard, разрешения и
 * кнопка «Открыть тревоги» (включает VPN и открывает страницу /m/ панели в
 * браузере — там уже подключён телефон и подписка на пуши).
 */
public final class MainActivity extends Activity implements Vpn.Listener {
    static final String ACTION_OPEN = "by.csl.zentrix.OPEN";
    private static final int RQ_VPN = 1, RQ_FILE = 2, RQ_NOTIFY = 3;

    private TextView status, cfgInfo;
    private EditText url, minutes, word;
    private Switch watch;
    private Runnable afterVpnGrant;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        buildUi();
        handle(getIntent());
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        setIntent(i);
        handle(i);
    }

    @Override
    protected void onResume() {
        super.onResume();
        Vpn.setListener(this);
        refresh();
    }

    @Override
    protected void onPause() {
        saveFields();
        Vpn.setListener(null);
        super.onPause();
    }

    @Override
    public void vpnChanged(Tunnel.State state, String error) {
        refresh();
        if (error != null) toast(error);
    }

    // ---------- интерфейс ----------

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private TextView text(LinearLayout root, String s, int sizeSp, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sizeSp);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, dp(10), 0, dp(4));
        root.addView(t);
        return t;
    }

    private Button button(LinearLayout root, String s, View.OnClickListener l) {
        Button btn = new Button(this);
        btn.setText(s);
        btn.setAllCaps(false);
        btn.setOnClickListener(l);
        root.addView(btn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        return btn;
    }

    private EditText field(LinearLayout root, String hint, int type) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setInputType(type);
        e.setSingleLine(true);
        root.addView(e);
        return e;
    }

    private void buildUi() {
        ScrollView sv = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(8), dp(16), dp(24));
        sv.addView(root);

        status = text(root, "", 15, true);

        Button open = button(root, "▶ Открыть тревоги", v -> openAlarms());
        open.setTextSize(18);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        root.addView(row);
        Button on = new Button(this);
        on.setText("Включить VPN");
        on.setAllCaps(false);
        on.setOnClickListener(v -> withVpnPermission(() -> Vpn.up(this, false, false, null)));
        Button off = new Button(this);
        off.setText("Выключить VPN");
        off.setAllCaps(false);
        off.setOnClickListener(v -> Vpn.down(this));
        LinearLayout.LayoutParams half = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        row.addView(on, half);
        row.addView(off, new LinearLayout.LayoutParams(half));

        text(root, "1. Адрес страницы тревог", 16, true);
        text(root, "Адрес панели внутри VPN, как в ссылке подключения телефона, например https://10.8.0.1:8767/m/", 13, false);
        url = field(root, "https://10.8.0.1:8767/m/", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);

        text(root, "2. Конфиг WireGuard", 16, true);
        text(root, "Файл .conf для этого телефона (выдаёт администратор VPN — на Ideco, MikroTik, сервере WireGuard). "
                + "Хранится зашифрованным ключом Android Keystore и не попадает в резервные копии.", 13, false);
        cfgInfo = text(root, "", 13, false);
        button(root, "Загрузить из файла", v -> pickFile());
        button(root, "Вставить из буфера обмена", v -> pasteConfig());
        button(root, "Удалить конфиг", v -> new AlertDialog.Builder(this)
                .setMessage("Удалить конфиг WireGuard с телефона?")
                .setPositiveButton("Удалить", (d, w) -> {
                    Vpn.down(this);
                    Store.deleteConfig(this);
                    refresh();
                })
                .setNegativeButton("Отмена", null).show());

        text(root, "3. Разрешения", 16, true);
        button(root, "Разрешить VPN", v -> withVpnPermission(this::refresh));
        button(root, "Доступ к уведомлениям (VPN по пушу)", v -> {
            try {
                startActivity(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS));
            } catch (ActivityNotFoundException e) {
                toast("Откройте Настройки → Уведомления → Доступ к уведомлениям → Zentrix CSL");
            }
        });
        button(root, "Показывать уведомление «VPN включён»", v -> askNotify());

        text(root, "4. Пуш-уведомления", 16, true);
        watch = new Switch(this);
        watch.setText("Включать VPN, когда приходит пуш панели");
        watch.setPadding(0, dp(8), 0, dp(8));
        root.addView(watch);
        text(root, "Выключить VPN через, мин (0 — не выключать):", 13, false);
        minutes = field(root, "15", InputType.TYPE_CLASS_NUMBER);
        text(root, "Слово в уведомлении (необязательно, если адрес панели в уведомлении не виден):", 13, false);
        word = field(root, "Zentrix CSL", InputType.TYPE_CLASS_TEXT);

        text(root, "Пуши приходят в браузер, как раньше (страница /m/ панели). Приложение видит, что браузер показал "
                + "уведомление панели, и сразу включает WireGuard: к моменту нажатия на уведомление сеть монитора "
                + "уже доступна, страница тревог открывается и кнопки «Подтвердить» и «Закрыть» работают.", 12, false);

        setContentView(sv);
        url.setText(Store.url(this));
        minutes.setText(String.valueOf(Store.minutes(this)));
        word.setText(Store.word(this));
        watch.setChecked(Store.watch(this));
        watch.setOnCheckedChangeListener((v, on2) -> Store.setWatch(this, on2));
    }

    private void refresh() {
        if (status == null) return;
        StringBuilder sb = new StringBuilder();
        Tunnel.State st = Vpn.state();
        sb.append(st == Tunnel.State.UP ? "🟢 VPN включён" : "⚪ VPN выключен");
        long off = Vpn.offAt();
        if (st == Tunnel.State.UP && off > 0) {
            sb.append(" (до ").append(DateFormat.getTimeInstance(DateFormat.SHORT).format(new Date(off))).append(')');
        }
        if (!Store.hasConfig(this)) sb.append("\n⚠ конфиг WireGuard не загружен");
        if (VpnService.prepare(this) != null) sb.append("\n⚠ нет разрешения на VPN");
        if (!listenerEnabled()) sb.append("\n⚠ нет доступа к уведомлениям — VPN по пушу не включится");
        if (Store.url(this).isEmpty()) sb.append("\n⚠ не задан адрес страницы тревог");
        long last = Store.last(this);
        if (last > 0) {
            sb.append("\nПоследний пуш панели: ")
                    .append(DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(new Date(last)));
        }
        String err = Vpn.lastError();
        if (err != null) sb.append("\nОшибка: ").append(err);
        status.setText(sb);
        cfgInfo.setText(cfgSummary());
    }

    private String cfgSummary() {
        if (!Store.hasConfig(this)) return "Конфиг не загружен.";
        try {
            String t = Store.loadConfig(this);
            return t == null ? "Конфиг не загружен." : "Загружен: " + Vpn.summary(t);
        } catch (Exception e) {
            return "Конфиг не читается (" + Vpn.describe(e) + ") — загрузите заново.";
        }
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

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }

    // ---------- действия ----------

    /** Проверить и сохранить адрес; false — адрес плохой (показано сообщение). */
    private boolean saveFields() {
        if (url == null) return false;
        try {
            Store.setMinutes(this, Integer.parseInt(minutes.getText().toString().trim()));
        } catch (NumberFormatException ignored) {
        }
        Store.setWord(this, word.getText().toString());
        String u = url.getText().toString().trim();
        if (u.isEmpty()) {
            Store.setUrl(this, "");
            return false;
        }
        Uri p = Uri.parse(u);
        if (!"https".equalsIgnoreCase(p.getScheme()) || TextUtils.isEmpty(p.getHost())) {
            toast("Адрес должен начинаться с https:// — страница тревог работает только по HTTPS");
            return false;
        }
        Store.setUrl(this, u);
        return true;
    }

    private void openAlarms() {
        if (!saveFields()) {
            if (Store.url(this).isEmpty()) toast("Укажите адрес страницы тревог");
            return;
        }
        withVpnPermission(() -> Vpn.up(this, true, false, this::openUrl));
    }

    /** Страница /m/ — в том браузере, где подключён телефон (Chrome — по умолчанию). */
    private void openUrl() {
        Uri u = Uri.parse(Store.url(this));
        Intent i = new Intent(Intent.ACTION_VIEW, u).addCategory(Intent.CATEGORY_BROWSABLE);
        try {
            startActivity(new Intent(i).setPackage("com.android.chrome"));
        } catch (ActivityNotFoundException e) {
            try {
                startActivity(i);
            } catch (ActivityNotFoundException e2) {
                toast("Нет браузера для открытия " + u);
            }
        }
    }

    private void withVpnPermission(Runnable r) {
        Intent i = VpnService.prepare(this);
        if (i == null) {
            r.run();
            return;
        }
        afterVpnGrant = r;
        try {
            startActivityForResult(i, RQ_VPN);
        } catch (ActivityNotFoundException e) {
            toast("Android не дал открыть запрос разрешения VPN");
        }
    }

    private void askNotify() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, RQ_NOTIFY);
        } else {
            Intent i = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
            try {
                startActivity(i);
            } catch (ActivityNotFoundException e) {
                toast("Уведомления уже разрешены");
            }
        }
    }

    private void pickFile() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
        try {
            startActivityForResult(i, RQ_FILE);
        } catch (ActivityNotFoundException e) {
            toast("Нет приложения для выбора файла");
        }
    }

    private void pasteConfig() {
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        ClipData cd = cm == null ? null : cm.getPrimaryClip();
        if (cd == null || cd.getItemCount() == 0 || cd.getItemAt(0).coerceToText(this) == null) {
            toast("Буфер обмена пуст");
            return;
        }
        importConfig(cd.getItemAt(0).coerceToText(this).toString(), false);
    }

    private String readUri(Uri u) {
        try (InputStream in = getContentResolver().openInputStream(u)) {
            if (in == null) return null;
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > Store.MAX_CONFIG) {
                    toast("Файл слишком большой для конфига WireGuard");
                    return null;
                }
            }
            return out.toString(StandardCharsets.UTF_8.name());
        } catch (Exception e) {
            toast("Не удалось прочитать файл: " + Vpn.describe(e));
            return null;
        }
    }

    /**
     * Проверить и сохранить конфиг. external — пришёл от другого приложения
     * («Открыть с помощью»): всегда спрашиваем подтверждение и показываем,
     * куда пойдёт трафик.
     */
    private void importConfig(String text, boolean external) {
        if (text == null) return;
        if (text.length() > Store.MAX_CONFIG) {
            toast("Слишком длинный текст для конфига WireGuard");
            return;
        }
        String err = Vpn.check(text);
        if (err != null) {
            toast("Это не конфиг WireGuard: " + err);
            return;
        }
        Runnable save = () -> {
            try {
                Store.saveConfig(this, text);
                Vpn.down(this); // следующий запуск — с новым конфигом
                toast("Конфиг WireGuard сохранён");
            } catch (Exception e) {
                toast("Не удалось сохранить: " + Vpn.describe(e));
            }
            refresh();
        };
        String msg = "Новый конфиг: " + Vpn.summary(text)
                + (Store.hasConfig(this) ? "\n\nТекущий конфиг будет заменён." : "");
        if (external) msg += "\n\nФайл передан другим приложением. Сохраняйте только конфиг, полученный от своего администратора.";
        new AlertDialog.Builder(this).setTitle("Сохранить конфиг WireGuard?").setMessage(msg)
                .setPositiveButton("Сохранить", (d, w) -> save.run())
                .setNegativeButton("Отмена", null).show();
    }

    private void handle(Intent i) {
        if (i == null) return;
        String a = i.getAction();
        if (ACTION_OPEN.equals(a)) {
            openAlarms();
        } else if (Intent.ACTION_VIEW.equals(a) && i.getData() != null) {
            importConfig(readUri(i.getData()), true);
        } else if (Intent.ACTION_SEND.equals(a)) {
            Uri u = i.getParcelableExtra(Intent.EXTRA_STREAM);
            if (u != null) importConfig(readUri(u), true);
            else if (i.getStringExtra(Intent.EXTRA_TEXT) != null) importConfig(i.getStringExtra(Intent.EXTRA_TEXT), true);
        }
        // повторный поворот экрана не должен снова импортировать файл
        i.setAction(Intent.ACTION_MAIN);
        i.setData(null);
    }

    @Override
    protected void onActivityResult(int rq, int res, Intent data) {
        super.onActivityResult(rq, res, data);
        if (rq == RQ_VPN) {
            Runnable r = afterVpnGrant;
            afterVpnGrant = null;
            if (res == RESULT_OK && r != null) r.run();
            else if (res != RESULT_OK) toast("Без разрешения VPN приложение не подключится к сети монитора");
            refresh();
        } else if (rq == RQ_FILE && res == RESULT_OK && data != null && data.getData() != null) {
            importConfig(readUri(data.getData()), false);
        }
    }
}
