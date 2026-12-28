package by.csl.zentrix;

import android.net.http.SslCertificate;
import android.os.Build;
import android.os.Bundle;

import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.Locale;

/**
 * Пиннинг сертификата сервера. Сертификат порта агентов самоподписанный
 * (loadOrCreateCert в internal/admin/server.go), поэтому центры
 * сертификации тут не помогают: доверяем ровно тому сертификату, SHA-256
 * которого записан в строке подключения (fp=…), как и программа рабочего
 * места на Windows.
 */
final class Pin {
    private Pin() {
    }

    static byte[] der(SslCertificate sc) {
        if (sc == null) return null;
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                X509Certificate x = sc.getX509Certificate();
                return x == null ? null : x.getEncoded();
            }
            Bundle b = SslCertificate.saveState(sc); // Android 8–9: DER лежит в состоянии
            return b == null ? null : b.getByteArray("x509-certificate");
        } catch (Exception e) {
            return null;
        }
    }

    static String sha256(byte[] der) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(der);
            StringBuilder sb = new StringBuilder();
            for (byte x : d) sb.append(String.format(Locale.ROOT, "%02x", x));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    static boolean matches(SslCertificate sc, String fp) {
        byte[] d = der(sc);
        if (d == null || fp == null || fp.length() != 64) return false;
        return MessageDigest.isEqual(sha256(d).getBytes(), fp.toLowerCase(Locale.ROOT).getBytes());
    }
}
