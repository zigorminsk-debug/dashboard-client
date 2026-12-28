package by.csl.zentrix;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Таймер автоотключения и кнопка «Выключить VPN» в уведомлении. Receiver
 * не экспортирован: вызвать его может только PendingIntent этого приложения.
 */
public final class OffReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent i) {
        Wg.down(c, false);
    }
}
