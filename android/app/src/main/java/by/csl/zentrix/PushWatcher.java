package by.csl.zentrix;

import android.app.Notification;
import android.os.Bundle;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Пуш панели приходит в браузер (Web Push, доставка Google FCM, текст
 * зашифрован RFC 8291 — схема и ключи панели не меняются). Как только
 * браузер показал уведомление с адресом сервера (или страницы /m/), приложение
 * включает настроенный туннель в приложении WireGuard — к нажатию на
 * уведомление сеть монитора уже доступна, кнопки «Подтвердить»/«Закрыть»
 * работают. Само уведомление браузера приложение не трогает.
 *
 * Приложение читает только уведомления браузеров из списка ниже; текст
 * уведомлений никуда не сохраняется и не отправляется.
 */
public final class PushWatcher extends NotificationListenerService {
    static final Set<String> BROWSERS = new HashSet<>(Arrays.asList(
            "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary",
            "com.google.android.apps.chrome", "com.microsoft.emmx", "com.sec.android.app.sbrowser",
            "com.brave.browser", "com.yandex.browser", "org.mozilla.firefox"));

    private static final String[] TEXT_KEYS = {
            Notification.EXTRA_TITLE, Notification.EXTRA_TEXT, Notification.EXTRA_SUB_TEXT,
            Notification.EXTRA_BIG_TEXT, Notification.EXTRA_INFO_TEXT, Notification.EXTRA_SUMMARY_TEXT,
            Notification.EXTRA_TITLE_BIG};

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        if (sbn == null || !BROWSERS.contains(sbn.getPackageName())) return;
        if (!Store.watch(this)) return;
        Conn conn = Store.conn(this);
        if (conn == null) return;
        Notification n = sbn.getNotification();
        if (n == null || (n.flags & Notification.FLAG_GROUP_SUMMARY) != 0) return;
        // Chrome кладёт адрес сайта в тег («p#https://хост:порт#…»), в канал
        // («web:https://хост:порт») и в подзаголовок уведомления.
        StringBuilder hay = new StringBuilder();
        hay.append(sbn.getTag()).append('\n').append(n.getChannelId()).append('\n').append(n.getGroup()).append('\n');
        Bundle ex = n.extras;
        if (ex != null) {
            for (String k : TEXT_KEYS) {
                CharSequence cs = ex.getCharSequence(k);
                if (cs != null) hay.append(cs).append('\n');
            }
        }
        String s = hay.toString();
        if (!Match.hasHost(s, conn.host) && !Match.hasHost(s, Store.pushHost(this))
                && !Match.hasWord(s, Store.word(this))) return;
        Store.setLast(this, System.currentTimeMillis());
        Wg.up(this, true);
    }
}
