package by.csl.zentrix;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Настройки приложения. Строка подключения к серверу (в ней ключ доступа
 * рабочего места) хранится только зашифрованной: AES-256-GCM, ключ создаётся
 * в Android Keystore и не покидает его (на телефонах с TEE/StrongBox —
 * аппаратно). Резервное копирование отключено (allowBackup=false, no_backup.xml).
 *
 * Конфиг WireGuard приложение больше не хранит: туннелем управляет
 * официальное приложение WireGuard, уже настроенное владельцем. Старый
 * конфиг (версии 1.0.3 и раньше) стирается при первом запуске.
 */
final class Store {
    static final int MAX_CONN = 4096;
    private static final String ALIAS = "zentrix-wg";
    private static final String K_CONN = "conn", K_TUN = "tun", K_MIN = "min", K_WATCH = "watch",
            K_WORD = "word", K_LAST = "last", K_PUSH = "url", K_OURS = "ours", K_OLD_CFG = "cfg";

    private Store() {
    }

    private static SharedPreferences p(Context c) {
        return c.getApplicationContext().getSharedPreferences("z", Context.MODE_PRIVATE);
    }

    /** Стирает конфиг встроенного туннеля прежних версий (в нём закрытый ключ). */
    static void migrate(Context c) {
        if (p(c).contains(K_OLD_CFG)) p(c).edit().remove(K_OLD_CFG).apply();
    }

    private static SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(ALIAS)) {
            return ((KeyStore.SecretKeyEntry) ks.getEntry(ALIAS, null)).getSecretKey();
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return kg.generateKey();
    }

    static void saveConn(Context c, String text) throws Exception {
        Cipher ci = Cipher.getInstance("AES/GCM/NoPadding");
        ci.init(Cipher.ENCRYPT_MODE, key());
        byte[] ct = ci.doFinal(text.getBytes(StandardCharsets.UTF_8));
        String v = Base64.encodeToString(ci.getIV(), Base64.NO_WRAP) + ":"
                + Base64.encodeToString(ct, Base64.NO_WRAP);
        p(c).edit().putString(K_CONN, v).apply();
    }

    /** Строка подключения nmsrv://… или null, если сервер не задан. */
    static String loadConn(Context c) {
        String v = p(c).getString(K_CONN, null);
        if (v == null) return null;
        try {
            int i = v.indexOf(':');
            if (i <= 0) return null;
            byte[] iv = Base64.decode(v.substring(0, i), Base64.NO_WRAP);
            byte[] ct = Base64.decode(v.substring(i + 1), Base64.NO_WRAP);
            Cipher ci = Cipher.getInstance("AES/GCM/NoPadding");
            ci.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, iv));
            return new String(ci.doFinal(ct), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null; // ключ Keystore утерян (сброс блокировки экрана и т.п.) — ввести заново
        }
    }

    /** Разобранное подключение или null. */
    static Conn conn(Context c) {
        try {
            String s = loadConn(c);
            return s == null ? null : Conn.parse(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    static void deleteConn(Context c) {
        p(c).edit().remove(K_CONN).apply();
    }

    /** Имя туннеля в приложении WireGuard (как в его списке). */
    static String tunnel(Context c) {
        return p(c).getString(K_TUN, "");
    }

    static void setTunnel(Context c, String t) {
        p(c).edit().putString(K_TUN, t.trim()).apply();
    }

    /** Необязательный адрес страницы телефона /m/ (если пуши идут через другой адрес, например relay). */
    static String pushUrl(Context c) {
        return p(c).getString(K_PUSH, "");
    }

    static void setPushUrl(Context c, String u) {
        p(c).edit().putString(K_PUSH, u.trim()).apply();
    }

    /** Хост страницы /m/ из pushUrl или null. */
    static String pushHost(Context c) {
        String u = pushUrl(c);
        if (u.isEmpty()) return null;
        String h = Uri.parse(u).getHost();
        return h == null || h.isEmpty() ? null : h.toLowerCase();
    }

    /** Через сколько минут туннель, включённый приложением, выключится сам; 0 — не выключать. */
    static int minutes(Context c) {
        return p(c).getInt(K_MIN, 15);
    }

    static void setMinutes(Context c, int m) {
        p(c).edit().putInt(K_MIN, Math.max(0, Math.min(m, 24 * 60))).apply();
    }

    static boolean watch(Context c) {
        return p(c).getBoolean(K_WATCH, true);
    }

    static void setWatch(Context c, boolean on) {
        p(c).edit().putBoolean(K_WATCH, on).apply();
    }

    /** Необязательное слово: уведомление браузера с ним тоже включает туннель. */
    static String word(Context c) {
        return p(c).getString(K_WORD, "");
    }

    static void setWord(Context c, String w) {
        p(c).edit().putString(K_WORD, w.trim()).apply();
    }

    /** Время последнего пуша панели, на который сработало приложение (мс). */
    static long last(Context c) {
        return p(c).getLong(K_LAST, 0);
    }

    static void setLast(Context c, long t) {
        p(c).edit().putLong(K_LAST, t).apply();
    }

    /**
     * true — туннель включило это приложение (до этого VPN был выключен):
     * только такой туннель выключается по таймеру. Если владелец держит
     * WireGuard включённым сам, приложение его не трогает.
     */
    static boolean ours(Context c) {
        return p(c).getBoolean(K_OURS, false);
    }

    static void setOurs(Context c, boolean v) {
        p(c).edit().putBoolean(K_OURS, v).apply();
    }
}
