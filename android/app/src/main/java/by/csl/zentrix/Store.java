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
 * Настройки приложения. Конфиг WireGuard (в нём закрытый ключ) хранится
 * только зашифрованным: AES-256-GCM, ключ создаётся в Android Keystore и
 * не покидает его (на телефонах с TEE/StrongBox — аппаратно). Резервное
 * копирование отключено (allowBackup=false, no_backup.xml).
 */
final class Store {
    static final int MAX_CONFIG = 64 * 1024;
    private static final String ALIAS = "zentrix-wg";
    private static final String K_CFG = "cfg", K_URL = "url", K_MIN = "min", K_WATCH = "watch",
            K_WORD = "word", K_LAST = "last";

    private Store() {
    }

    private static SharedPreferences p(Context c) {
        return c.getApplicationContext().getSharedPreferences("z", Context.MODE_PRIVATE);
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

    static void saveConfig(Context c, String text) throws Exception {
        Cipher ci = Cipher.getInstance("AES/GCM/NoPadding");
        ci.init(Cipher.ENCRYPT_MODE, key());
        byte[] ct = ci.doFinal(text.getBytes(StandardCharsets.UTF_8));
        String v = Base64.encodeToString(ci.getIV(), Base64.NO_WRAP) + ":"
                + Base64.encodeToString(ct, Base64.NO_WRAP);
        p(c).edit().putString(K_CFG, v).apply();
    }

    /** Расшифрованный конфиг или null, если он не загружен. */
    static String loadConfig(Context c) throws Exception {
        String v = p(c).getString(K_CFG, null);
        if (v == null) return null;
        int i = v.indexOf(':');
        if (i <= 0) return null;
        byte[] iv = Base64.decode(v.substring(0, i), Base64.NO_WRAP);
        byte[] ct = Base64.decode(v.substring(i + 1), Base64.NO_WRAP);
        Cipher ci = Cipher.getInstance("AES/GCM/NoPadding");
        ci.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, iv));
        return new String(ci.doFinal(ct), StandardCharsets.UTF_8);
    }

    static boolean hasConfig(Context c) {
        return p(c).contains(K_CFG);
    }

    static void deleteConfig(Context c) {
        p(c).edit().remove(K_CFG).apply();
    }

    /** Адрес страницы тревог панели (https://<адрес в VPN>:8767/m/). */
    static String url(Context c) {
        return p(c).getString(K_URL, "");
    }

    static void setUrl(Context c, String url) {
        p(c).edit().putString(K_URL, url).apply();
    }

    /** Хост панели из адреса — по нему узнаём её пуши; null — адрес не задан. */
    static String host(Context c) {
        String u = url(c);
        if (u.isEmpty()) return null;
        String h = Uri.parse(u).getHost();
        return h == null || h.isEmpty() ? null : h.toLowerCase();
    }

    /** Через сколько минут VPN, включённый пушем, выключится сам; 0 — не выключать. */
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

    /** Необязательное слово: уведомление браузера с ним тоже включает VPN. */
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
}
