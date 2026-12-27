package by.csl.zentrix;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Handler;
import android.os.Looper;

import com.wireguard.android.backend.BackendException;
import com.wireguard.android.backend.GoBackend;
import com.wireguard.android.backend.Tunnel;
import com.wireguard.config.Config;

import java.io.BufferedReader;
import java.io.StringReader;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Туннель WireGuard к сети главного монитора (встроенная библиотека
 * com.wireguard.android:tunnel — userspace wireguard-go, отдельное
 * приложение WireGuard не нужно). Все операции — в одном фоновом потоке.
 */
final class Vpn {
    static final String NAME = "zentrix";
    private static final int NOTIFY_ID = 1;

    interface Listener {
        void vpnChanged(Tunnel.State state, String error);
    }

    private static final ExecutorService EX = Executors.newSingleThreadExecutor();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static GoBackend backend;
    private static volatile Tunnel.State state = Tunnel.State.DOWN;
    private static volatile String lastError;
    private static volatile Listener listener;
    private static Context app;
    private static long offAt;

    private static final Tunnel TUN = new Tunnel() {
        @Override
        public String getName() {
            return NAME;
        }

        @Override
        public void onStateChange(State s) {
            state = s;
            fire();
        }
    };

    private static final Runnable OFF = () -> {
        if (app != null) down(app);
    };

    private Vpn() {
    }

    private static synchronized GoBackend backend(Context c) {
        if (backend == null) backend = new GoBackend(c.getApplicationContext());
        return backend;
    }

    static Tunnel.State state() {
        return state;
    }

    static String lastError() {
        return lastError;
    }

    /** Время автоотключения (мс) или 0. */
    static long offAt() {
        return offAt;
    }

    static void setListener(Listener l) {
        listener = l;
    }

    private static void fire() {
        MAIN.post(() -> {
            Listener l = listener;
            if (l != null) l.vpnChanged(state, lastError);
        });
    }

    /**
     * Поднять туннель. timed — выключить через Store.minutes; notify — показать
     * своё уведомление «VPN включён — открыть тревоги»; then — выполнить в
     * главном потоке, когда туннель поднят.
     */
    static void up(Context ctx, boolean timed, boolean notify, Runnable then) {
        final Context c = ctx.getApplicationContext();
        app = c;
        EX.execute(() -> {
            String err = null;
            try {
                if (VpnService.prepare(c) != null) {
                    throw new IllegalStateException("нет разрешения на VPN: откройте Zentrix CSL и нажмите «Разрешить VPN»");
                }
                GoBackend b = backend(c);
                if (b.getState(TUN) != Tunnel.State.UP) {
                    String text = Store.loadConfig(c);
                    if (text == null) throw new IllegalStateException("конфиг WireGuard не загружен");
                    Config cfg = Config.parse(new BufferedReader(new StringReader(text)));
                    state = b.setState(TUN, Tunnel.State.UP, cfg);
                } else {
                    state = Tunnel.State.UP;
                }
            } catch (Exception e) {
                err = describe(e);
            }
            lastError = err;
            final String fe = err;
            MAIN.post(() -> {
                if (fe == null) {
                    MAIN.removeCallbacks(OFF);
                    int m = Store.minutes(c);
                    if (timed && m > 0) {
                        offAt = System.currentTimeMillis() + m * 60_000L;
                        MAIN.postDelayed(OFF, m * 60_000L);
                    } else if (!timed) {
                        offAt = 0;
                    }
                    if (notify) showNotification(c, null);
                    if (then != null) then.run();
                } else if (notify) {
                    showNotification(c, fe);
                }
            });
            fire();
        });
    }

    static void down(Context ctx) {
        final Context c = ctx.getApplicationContext();
        MAIN.removeCallbacks(OFF);
        offAt = 0;
        EX.execute(() -> {
            String err = null;
            try {
                state = backend(c).setState(TUN, Tunnel.State.DOWN, null);
            } catch (Exception e) {
                err = describe(e);
            }
            lastError = err;
            c.getSystemService(NotificationManager.class).cancel(NOTIFY_ID);
            fire();
        });
    }

    /** Проверить конфиг (без сохранения): null — всё в порядке, иначе текст ошибки. */
    static String check(String text) {
        try {
            Config.parse(new BufferedReader(new StringReader(text)));
            return null;
        } catch (Exception e) {
            return describe(e);
        }
    }

    /** Краткое описание конфига без ключей: адрес интерфейса и сервер. */
    static String summary(String text) {
        try {
            Config cfg = Config.parse(new BufferedReader(new StringReader(text)));
            StringBuilder sb = new StringBuilder();
            sb.append("адрес ").append(cfg.getInterface().getAddresses());
            cfg.getPeers().forEach(p -> p.getEndpoint().ifPresent(e -> sb.append(", сервер ").append(e)));
            return sb.toString();
        } catch (Exception e) {
            return "ошибка: " + describe(e);
        }
    }

    static String describe(Exception e) {
        if (e instanceof BackendException) {
            switch (((BackendException) e).getReason()) {
                case VPN_NOT_AUTHORIZED:
                    return "нет разрешения на VPN";
                case UNABLE_TO_START_VPN:
                    return "Android не запустил VPN (включён «Постоянный VPN» другого приложения?)";
                case TUN_CREATION_ERROR:
                    return "не удалось создать интерфейс VPN";
                case GO_ACTIVATION_ERROR_CODE:
                    return "WireGuard не запустился: проверьте конфиг";
                case DNS_RESOLUTION_FAILURE:
                    return "не удалось найти адрес сервера WireGuard (DNS)";
                default:
                    return "WireGuard: " + ((BackendException) e).getReason();
            }
        }
        String m = e.getMessage();
        return m == null || m.isEmpty() ? e.getClass().getSimpleName() : m;
    }

    private static void showNotification(Context c, String error) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (!nm.areNotificationsEnabled()) return;
        Intent open = new Intent(c, MainActivity.class).setAction(MainActivity.ACTION_OPEN)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent piOpen = PendingIntent.getActivity(c, 1, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder b = new Notification.Builder(c, App.CH_VPN)
                .setSmallIcon(R.drawable.ic_stat)
                .setContentIntent(piOpen)
                .setAutoCancel(true)
                .setOnlyAlertOnce(true);
        if (error != null) {
            b.setContentTitle("Zentrix CSL: VPN не включился").setContentText(error)
                    .setStyle(new Notification.BigTextStyle().bigText(error));
        } else {
            int m = Store.minutes(c);
            String t = m > 0 ? "Выключится через " + m + " мин. " : "";
            b.setContentTitle("VPN к сети монитора включён")
                    .setContentText(t + "Нажмите — откроются тревоги.");
            PendingIntent piOff = PendingIntent.getBroadcast(c, 2, new Intent(c, OffReceiver.class),
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            b.addAction(new Notification.Action.Builder(null, "Выключить VPN", piOff).build());
        }
        nm.notify(NOTIFY_ID, b.build());
    }
}
