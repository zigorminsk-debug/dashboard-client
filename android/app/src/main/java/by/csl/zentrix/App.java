package by.csl.zentrix;

import android.app.Application;
import android.app.NotificationChannel;
import android.app.NotificationManager;

/** Каналы уведомлений создаются один раз при запуске процесса. */
public final class App extends Application {
    static final String CH_VPN = "vpn";

    @Override
    public void onCreate() {
        super.onCreate();
        NotificationManager nm = getSystemService(NotificationManager.class);
        NotificationChannel ch = new NotificationChannel(CH_VPN, "VPN к сети монитора",
                NotificationManager.IMPORTANCE_DEFAULT);
        ch.setDescription("WireGuard включён по пушу Zentrix CSL — нажмите, чтобы открыть тревоги в панели");
        ch.setShowBadge(false);
        nm.createNotificationChannel(ch);
    }
}
