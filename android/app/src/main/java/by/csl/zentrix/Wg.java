package by.csl.zentrix;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;

/**
 * Управление уже настроенным туннелем в официальном приложении WireGuard
 * (com.wireguard.android). Своего VPN приложение не поднимает и ключей
 * WireGuard не видит.
 *
 * Включение и выключение — штатным способом WireGuard: широковещательные
 * SET_TUNNEL_UP / SET_TUNNEL_DOWN с именем туннеля. WireGuard принимает их
 * только от приложений с разрешением «управлять туннелями WireGuard»
 * (CONTROL_TUNNELS, выдаёт владелец) и только если в WireGuard включено
 * «Разрешить управление через внешние приложения». Иначе команда молча
 * игнорируется — тогда приложение подсказывает включить туннель вручную.
 */
final class Wg {
    static final String PKG = "com.wireguard.android";
    static final String PERM = "com.wireguard.android.permission.CONTROL_TUNNELS";
    private static final String UP = "com.wireguard.android.action.SET_TUNNEL_UP";
    private static final String DOWN = "com.wireguard.android.action.SET_TUNNEL_DOWN";
    static final int NOTIFY_ID = 1;

    private Wg() {
    }

    static boolean installed(Context c) {
        try {
            c.getPackageManager().getPackageInfo(PKG, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    static boolean permitted(Context c) {
        return c.checkSelfPermission(PERM) == PackageManager.PERMISSION_GRANTED;
    }

    /** Может ли приложение само переключать туннель (WireGuard стоит, разрешение есть, имя задано). */
    static boolean canControl(Context c) {
        return installed(c) && permitted(c) && !Store.tunnel(c).isEmpty();
    }

    /** Активен ли сейчас какой-нибудь VPN на телефоне. */
    static boolean vpnActive(Context c) {
        ConnectivityManager cm = c.getSystemService(ConnectivityManager.class);
        if (cm == null) return false;
        for (Network n : cm.getAllNetworks()) {
            NetworkCapabilities nc = cm.getNetworkCapabilities(n);
            if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return true;
        }
        return false;
    }

    /**
     * Включить туннель. Если VPN уже работает — ничего не делает и таймер не
     * ставит (туннель включил владелец, и выключать его не нам).
     *
     * @return true — команда отправлена (или VPN уже был включён)
     */
    static boolean up(Context c, boolean fromPush) {
        if (vpnActive(c)) return true;
        if (!canControl(c)) return false;
        Intent i = new Intent(UP).setPackage(PKG).putExtra("tunnel", Store.tunnel(c));
        c.sendBroadcast(i);
        Store.setOurs(c, true);
        scheduleOff(c);
        if (fromPush) notifyUp(c);
        return true;
    }

    /** Выключить туннель, включённый приложением (или по кнопке владельца — force). */
    static void down(Context c, boolean force) {
        cancelOff(c);
        c.getSystemService(NotificationManager.class).cancel(NOTIFY_ID);
        if (!force && !Store.ours(c)) return;
        Store.setOurs(c, false);
        if (!canControl(c)) return;
        c.sendBroadcast(new Intent(DOWN).setPackage(PKG).putExtra("tunnel", Store.tunnel(c)));
    }

    /** Открыть приложение WireGuard (включить туннель вручную, настройки). */
    static Intent launch(Context c) {
        return c.getPackageManager().getLaunchIntentForPackage(PKG);
    }

    private static PendingIntent offIntent(Context c) {
        return PendingIntent.getBroadcast(c, 2, new Intent(c, OffReceiver.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    /** Таймер автоотключения (неточный будильник — особых разрешений не нужно). */
    static void scheduleOff(Context c) {
        int m = Store.minutes(c);
        AlarmManager am = c.getSystemService(AlarmManager.class);
        am.cancel(offIntent(c));
        if (m <= 0) return;
        am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                SystemClock.elapsedRealtime() + m * 60_000L, offIntent(c));
    }

    static void cancelOff(Context c) {
        c.getSystemService(AlarmManager.class).cancel(offIntent(c));
    }

    /** «WireGuard включён — открыть тревоги» с кнопкой «Выключить VPN». */
    private static void notifyUp(Context c) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (!nm.areNotificationsEnabled()) return;
        Intent open = new Intent(c, MainActivity.class).setAction(MainActivity.ACTION_ALERTS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent piOpen = PendingIntent.getActivity(c, 1, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        int m = Store.minutes(c);
        Notification.Builder b = new Notification.Builder(c, App.CH_VPN)
                .setSmallIcon(R.drawable.ic_stat)
                .setColor(0xFF2EE8A5)
                .setContentTitle("WireGuard включён: пуш Zentrix CSL")
                .setContentText(m > 0 ? "Нажмите, чтобы открыть тревоги. Выключится сам через " + m + " мин."
                        : "Нажмите, чтобы открыть тревоги")
                .setContentIntent(piOpen)
                .setAutoCancel(true)
                .setOnlyAlertOnce(true)
                .addAction(new Notification.Action.Builder(null, "Выключить VPN", offIntent(c)).build());
        nm.notify(NOTIFY_ID, b.build());
    }
}
