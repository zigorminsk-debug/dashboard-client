package by.csl.zentrix;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.SslErrorHandler;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Главный экран — полная панель монитора Zentrix CSL, та же, что открывается
 * в браузере на другом компьютере: порт рабочих мест сервера (8766, TLS),
 * вход по ключу рабочего места (права «Просмотр» или «Полные» назначаются на
 * сервере, каждое подключение с нового адреса сервер пишет в журнал).
 *
 * Сеть: перед загрузкой приложение включает туннель в уже настроенном
 * приложении WireGuard (если VPN выключен и это разрешено) и ждёт, пока
 * сервер станет доступен.
 *
 * Безопасность WebView: только адрес сервера из строки подключения, его
 * самоподписанный сертификат проверяется по отпечатку (Pin), остальные
 * ссылки открываются во внешнем браузере; нет доступа к файлам телефона и
 * мостов JavaScript → Java.
 */
public final class MainActivity extends Activity {
    static final String ACTION_ALERTS = "by.csl.zentrix.ALERTS";
    private static final int RQ_FILE = 4;
    private static final long PROBE_MS = 25_000;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    private WebView web;
    private LinearLayout cover;
    private ProgressBar spin;
    private TextView coverTitle, coverText, sub, dot;
    private Button bRetry, bWg, bSetup;

    private Conn conn;
    private String connKey = "";
    private boolean loaded, wantAlerts, setupOffered, failed, failNet;
    private int gen;
    private long lastTouch;
    private ValueCallback<Uri[]> fileCb;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Store.migrate(this);
        buildUi();
        handle(getIntent());
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        setIntent(i);
        handle(i);
    }

    private void handle(Intent i) {
        if (i != null && ACTION_ALERTS.equals(i.getAction())) {
            wantAlerts = true;
            if (loaded && conn != null) openAlerts();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        web.onResume();
        Conn c = Store.conn(this);
        String key = c == null ? "" : c.base() + "|" + c.token + "|" + c.fp;
        if (c == null) {
            conn = null;
            connKey = "";
            loaded = false;
            web.loadUrl("about:blank");
            showCover(false, "Сервер не задан",
                    "Вставьте строку подключения рабочего места в настройках приложения.", false, true);
            if (!setupOffered) {
                setupOffered = true;
                startActivity(new Intent(this, SetupActivity.class));
            }
            return;
        }
        if (!key.equals(connKey)) {
            conn = c;
            connKey = key;
            loaded = false;
            failed = false;
        }
        // вернулись из WireGuard, где туннель включили вручную, — подключаемся сами
        if (failed && failNet && Wg.vpnActive(this)) failed = false;
        if (Store.ours(this)) Wg.scheduleOff(this); // пока панелью пользуются, таймер отодвигается
        refreshBar();
        if (!loaded && !failed) connect();
    }

    @Override
    protected void onPause() {
        web.onPause();
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        io.shutdownNow();
        web.destroy();
        super.onDestroy();
    }

    @Override
    public void onUserInteraction() {
        super.onUserInteraction();
        long now = SystemClock.elapsedRealtime();
        if (now - lastTouch > 60_000 && Store.ours(this)) {
            lastTouch = now;
            Wg.scheduleOff(this);
        }
    }

    @Override
    public void onBackPressed() {
        if (web.canGoBack()) {
            web.goBack();
            return;
        }
        super.onBackPressed();
    }

    // ---------------------------------------------------------------- UI

    private void buildUi() {
        getWindow().setStatusBarColor(Ui.BG2);
        getWindow().setNavigationBarColor(Ui.BG);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Ui.BG2);
        Ui.insets(root);

        // верхняя полоса — как боковое меню панели (--bg2, рамка --line)
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(Ui.BG2);
        int p = Ui.dp(this, 10);
        bar.setPadding(p, 0, Ui.dp(this, 4), 0);
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.ic_fg); // щит монитора (передний план иконки)
        bar.addView(logo, new LinearLayout.LayoutParams(Ui.dp(this, 40), Ui.dp(this, 40)));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setPadding(p, 0, 0, 0);
        titles.addView(Ui.text(this, "Zentrix CSL", 15, Ui.TEXT, true));
        LinearLayout line = new LinearLayout(this);
        line.setGravity(Gravity.CENTER_VERTICAL);
        dot = Ui.text(this, "●", 11, Ui.MUTED, false);
        line.addView(dot);
        sub = Ui.text(this, "", 12, Ui.MUTED, false);
        sub.setSingleLine(true);
        sub.setPadding(Ui.dp(this, 4), 0, 0, 0);
        line.addView(sub);
        titles.addView(line);
        bar.addView(titles, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        bar.addView(barButton("⟳", "Обновить", v -> reconnect()));
        bar.addView(barButton("🛡", "WireGuard", v -> toggleVpn()));
        bar.addView(barButton("⚙", "Настройки приложения", v -> startActivity(new Intent(this, SetupActivity.class))));
        root.addView(bar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, Ui.dp(this, 52)));
        View hr = new View(this);
        hr.setBackgroundColor(Ui.LINE);
        root.addView(hr, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, Ui.dp(this, 1)));

        FrameLayout body = new FrameLayout(this);
        body.setBackgroundColor(Ui.BG);
        web = new WebView(this);
        web.setBackgroundColor(Ui.BG);
        setupWeb();
        body.addView(web, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        cover = new LinearLayout(this);
        cover.setOrientation(LinearLayout.VERTICAL);
        cover.setGravity(Gravity.CENTER);
        cover.setBackgroundColor(Ui.BG);
        int cp = Ui.dp(this, 24);
        cover.setPadding(cp, cp, cp, cp);
        cover.setClickable(true);
        spin = new ProgressBar(this);
        spin.setIndeterminateTintList(android.content.res.ColorStateList.valueOf(Ui.ACCENT));
        cover.addView(spin);
        coverTitle = Ui.text(this, "", 18, Ui.TEXT, true);
        coverTitle.setGravity(Gravity.CENTER);
        cover.addView(coverTitle, Ui.wrap(this, 14));
        coverText = Ui.text(this, "", 14, Ui.MUTED, false);
        coverText.setGravity(Gravity.CENTER);
        cover.addView(coverText, Ui.wrap(this, 8));
        bRetry = Ui.button(this, cover, "Повторить", Ui.PRIMARY, v -> reconnect());
        bWg = Ui.button(this, cover, "Открыть WireGuard", Ui.PLAIN, v -> openWireGuard());
        bSetup = Ui.button(this, cover, "Настройки приложения", Ui.PLAIN,
                v -> startActivity(new Intent(this, SetupActivity.class)));
        body.addView(cover, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        root.addView(body, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        setContentView(root);
    }

    private TextView barButton(String s, String desc, View.OnClickListener l) {
        TextView t = Ui.text(this, s, 20, Ui.TEXT, false);
        t.setGravity(Gravity.CENTER);
        t.setContentDescription(desc);
        t.setBackground(new android.graphics.drawable.RippleDrawable(
                android.content.res.ColorStateList.valueOf(0x33FFFFFF), null,
                Ui.round(this, 0xFFFFFFFF, 0, 8)));
        t.setOnClickListener(l);
        t.setLayoutParams(new LinearLayout.LayoutParams(Ui.dp(this, 44), Ui.dp(this, 44)));
        return t;
    }

    private void refreshBar() {
        boolean vpn = Wg.vpnActive(this);
        dot.setTextColor(vpn ? Ui.OK : Ui.ERR);
        String s = vpn ? "VPN включён" : "VPN выключен";
        if (conn != null) s += " · " + conn.host;
        sub.setText(s);
    }

    private void showCover(boolean busy, String title, String text, boolean wg, boolean setup) {
        cover.setVisibility(View.VISIBLE);
        spin.setVisibility(busy ? View.VISIBLE : View.GONE);
        coverTitle.setText(title);
        coverText.setText(text);
        bRetry.setVisibility(busy || conn == null ? View.GONE : View.VISIBLE);
        bWg.setVisibility(wg ? View.VISIBLE : View.GONE);
        bSetup.setVisibility(setup ? View.VISIBLE : View.GONE);
    }

    private void fail(String title, String text, boolean wg) {
        failed = true;
        failNet = wg;
        loaded = false;
        showCover(false, title, text, wg, true);
        refreshBar();
    }

    private void openWireGuard() {
        Intent i = Wg.launch(this);
        if (i == null) {
            startActivity(new Intent(this, SetupActivity.class));
            return;
        }
        startActivity(i);
    }

    private void toggleVpn() {
        if (Wg.vpnActive(this)) {
            if (Wg.canControl(this)) {
                Wg.down(this, true);
                Toast.makeText(this, "Команда «выключить» отправлена в WireGuard", Toast.LENGTH_SHORT).show();
                ui.postDelayed(this::refreshBar, 2000);
            } else {
                openWireGuard();
            }
            return;
        }
        reconnect();
    }

    // ---------------------------------------------------------------- connection

    private void reconnect() {
        failed = false;
        loaded = false;
        if (conn != null) connect();
    }

    /** VPN → проверка доступности сервера → вход по ключу. */
    private void connect() {
        final Conn c = conn;
        if (c == null) return;
        final int g = ++gen;
        boolean vpnBefore = Wg.vpnActive(this);
        boolean sent = false;
        if (!vpnBefore) sent = Wg.up(this, false);
        showCover(true, "Подключение к серверу…",
                vpnBefore ? c.host + ":" + c.port
                        : sent ? "Включаю туннель «" + Store.tunnel(this) + "» в WireGuard"
                        : "VPN выключен — пробую без него", false, false);
        final boolean sentF = sent;
        io.execute(() -> {
            long end = SystemClock.elapsedRealtime() + PROBE_MS;
            boolean ok = false;
            while (SystemClock.elapsedRealtime() < end && !Thread.currentThread().isInterrupted()) {
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress(c.host, c.port), 2000);
                    ok = true;
                    break;
                } catch (Exception e) {
                    try {
                        Thread.sleep(1000);
                    } catch (InterruptedException ie) {
                        return;
                    }
                }
            }
            final boolean okF = ok;
            ui.post(() -> {
                if (g != gen || isDestroyed()) return;
                refreshBar();
                if (okF) {
                    login(c);
                    return;
                }
                boolean vpn = Wg.vpnActive(this);
                if (!vpn && sentF) {
                    fail("WireGuard не включился",
                            "Команда отправлена, но туннель не поднялся. В приложении WireGuard: ⋮ → Настройки → включите «Разрешить управление через внешние приложения». Проверьте имя туннеля «"
                                    + Store.tunnel(this) + "» в настройках этого приложения.", true);
                } else if (!vpn) {
                    fail("VPN выключен",
                            "Включите туннель в WireGuard вручную или разрешите приложению управлять им (Настройки приложения → WireGuard).", true);
                } else {
                    fail("Сервер недоступен",
                            "VPN включён, но " + c.host + ":" + c.port + " не отвечает. Проверьте, что туннель ведёт в сеть сервера, а на сервере включено подключение рабочих мест.", true);
                }
            });
        });
    }

    private void login(Conn c) {
        showCover(true, "Вход в панель…", c.host, false, false);
        String key;
        try {
            key = URLEncoder.encode(c.token, "UTF-8");
        } catch (java.io.UnsupportedEncodingException e) {
            return; // UTF-8 есть всегда
        }
        web.postUrl(c.base() + "/login", ("key=" + key).getBytes(StandardCharsets.UTF_8));
    }

    private void openAlerts() {
        wantAlerts = false;
        web.loadUrl(conn.base() + "/#/alerts");
    }

    // ---------------------------------------------------------------- WebView

    private void setupWeb() {
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true); // панель — одностраничное приложение
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setSupportMultipleWindows(false); // window.open (отчёты) — в этом же окне, «Назад» вернёт
        s.setGeolocationEnabled(false);
        s.setSaveFormData(false);
        s.setTextZoom(100);
        s.setUserAgentString(s.getUserAgentString() + " ZentrixCSL-Android/" + BuildConfig.VERSION_NAME);
        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, false);
        web.setDownloadListener((url, ua, cd, mime, len) -> Toast.makeText(this,
                "Скачивание файлов в приложении не поддерживается — откройте панель на компьютере",
                Toast.LENGTH_LONG).show());
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb, FileChooserParams fp) {
                if (fileCb != null) fileCb.onReceiveValue(null);
                fileCb = cb;
                try {
                    startActivityForResult(fp.createIntent(), RQ_FILE);
                } catch (ActivityNotFoundException e) {
                    fileCb = null;
                    return false;
                }
                return true;
            }
        });
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                Uri u = r.getUrl();
                if (conn != null && conn.sameOrigin(u)) return false;
                String sc = u.getScheme() == null ? "" : u.getScheme().toLowerCase();
                if (sc.equals("https") || sc.equals("http") || sc.equals("mailto") || sc.equals("tel")) {
                    try {
                        startActivity(new Intent(Intent.ACTION_VIEW, u).addCategory(Intent.CATEGORY_BROWSABLE));
                    } catch (ActivityNotFoundException ignored) {
                    }
                }
                return true;
            }

            @Override
            public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) {
                // самоподписанный сертификат сервера: доверяем только отпечатку из строки подключения
                if (conn != null && conn.sameOrigin(Uri.parse(e.getUrl())) && Pin.matches(e.getCertificate(), conn.fp)) {
                    h.proceed();
                    return;
                }
                h.cancel();
                fail("Сертификат сервера не совпал",
                        "Отпечаток сертификата не совпадает со строкой подключения. Если сертификат на сервере пересоздавали — вставьте новую строку подключения. Иначе это может быть подмена сервера: не продолжайте.", false);
            }

            @Override
            public void onPageFinished(WebView v, String url) {
                if (failed || conn == null || !conn.sameOrigin(Uri.parse(url))) return;
                Uri u = Uri.parse(url);
                if ("/login".equals(u.getPath())) return; // ответ разбирает onReceivedHttpError / страница входа
                if (v.getCertificate() == null || !Pin.matches(v.getCertificate(), conn.fp)) {
                    v.loadUrl("about:blank");
                    fail("Сертификат сервера не совпал", "Страница остановлена: сертификат не тот, что в строке подключения.", false);
                    return;
                }
                loaded = true;
                cover.setVisibility(View.GONE);
                if (wantAlerts) openAlerts();
            }

            @Override
            public void onReceivedHttpError(WebView v, WebResourceRequest r, WebResourceResponse resp) {
                if (!r.isForMainFrame()) return;
                int code = resp.getStatusCode();
                if (code == 401) {
                    fail("Ключ доступа не подошёл",
                            "Возможно, рабочее место удалено на сервере. Создайте новое (Настройки → «Сервер и рабочие места») и вставьте строку подключения заново.", false);
                } else if (code == 403) {
                    cover.setVisibility(View.GONE); // страница сервера сама объясняет причину
                }
            }

            @Override
            public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (!r.isForMainFrame()) return;
                fail("Нет связи с сервером", String.valueOf(e.getDescription()), true);
            }
        });
    }

    @Override
    protected void onActivityResult(int rq, int res, Intent data) {
        super.onActivityResult(rq, res, data);
        if (rq == RQ_FILE && fileCb != null) {
            fileCb.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(res, data));
            fileCb = null;
        }
    }
}
