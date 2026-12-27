package by.csl.zentrix;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** «Выключить VPN» из уведомления (receiver не экспортирован). */
public final class OffReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent i) {
        Vpn.down(c);
    }
}
