package by.csl.zentrix;

import android.net.Uri;

import java.util.Locale;

/**
 * Строка подключения рабочего места, которую выдаёт сервер (Настройки →
 * «Сервер и рабочие места» → «Добавить рабочее место»):
 * nmsrv://хост:порт/?t=КЛЮЧ&fp=SHA256. Разбор повторяет parseConnect в
 * internal/admin/remote.go. Без TLS (tls=0) приложение не подключается:
 * ключ доступа и вся панель иначе шли бы открытым текстом.
 */
final class Conn {
    final String host;
    final int port;
    final String token;
    final String fp; // SHA-256 сертификата сервера, 64 hex, нижний регистр

    private Conn(String host, int port, String token, String fp) {
        this.host = host;
        this.port = port;
        this.token = token;
        this.fp = fp;
    }

    static Conn parse(String s) {
        s = s == null ? "" : s.trim();
        if (s.isEmpty()) throw new IllegalArgumentException("вставьте строку подключения, выданную на сервере");
        Uri u = Uri.parse(s);
        if (!"nmsrv".equalsIgnoreCase(u.getScheme()) || u.getHost() == null || u.getHost().isEmpty()) {
            throw new IllegalArgumentException("строка подключения должна начинаться с nmsrv:// — скопируйте её целиком на сервере (Настройки → «Сервер и рабочие места»)");
        }
        String t = u.getQueryParameter("t");
        if (t == null || t.isEmpty()) throw new IllegalArgumentException("в строке подключения нет ключа доступа");
        if ("0".equals(u.getQueryParameter("tls"))) {
            throw new IllegalArgumentException("на сервере выключен TLS для порта агентов — включите его (Настройки → «Сервер и рабочие места»): без TLS ключ доступа шёл бы открытым текстом");
        }
        String fp = u.getQueryParameter("fp");
        fp = fp == null ? "" : fp.toLowerCase(Locale.ROOT);
        if (!fp.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("в строке подключения нет отпечатка сертификата сервера");
        int port = u.getPort() > 0 ? u.getPort() : 8766;
        return new Conn(u.getHost().toLowerCase(Locale.ROOT), port, t, fp);
    }

    /** https://хост:порт — без завершающего «/». */
    String base() {
        String h = host.indexOf(':') >= 0 ? "[" + host + "]" : host;
        return "https://" + h + ":" + port;
    }

    /** true, если адрес ведёт на этот же сервер (схема, хост и порт). */
    boolean sameOrigin(Uri u) {
        if (u == null || !"https".equalsIgnoreCase(u.getScheme()) || u.getHost() == null) return false;
        String h = u.getHost().toLowerCase(Locale.ROOT);
        if (h.startsWith("[") && h.endsWith("]")) h = h.substring(1, h.length() - 1);
        int p = u.getPort() > 0 ? u.getPort() : 443;
        return h.equals(host) && p == port;
    }
}
