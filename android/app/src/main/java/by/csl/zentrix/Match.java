package by.csl.zentrix;

import java.util.Locale;

/** Поиск адреса панели в тексте уведомления браузера. */
final class Match {
    private Match() {
    }

    private static boolean hostChar(char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
    }

    /**
     * true, если host встречается в hay как отдельное имя: 10.8.0.1 находится в
     * «https://10.8.0.1:8767», но не в «10.8.0.10» и не в «110.8.0.1».
     */
    static boolean hasHost(String hay, String host) {
        if (hay == null || host == null || host.isEmpty()) return false;
        String h = hay.toLowerCase(Locale.ROOT);
        String n = host.toLowerCase(Locale.ROOT);
        for (int i = h.indexOf(n); i >= 0; i = h.indexOf(n, i + 1)) {
            int end = i + n.length();
            boolean okBefore = i == 0 || (!hostChar(h.charAt(i - 1)) && h.charAt(i - 1) != '.');
            boolean okAfter = end == h.length()
                    || (!hostChar(h.charAt(end)) && !(h.charAt(end) == '.' && end + 1 < h.length()
                    && hostChar(h.charAt(end + 1))));
            if (okBefore && okAfter) return true;
        }
        return false;
    }

    static boolean hasWord(String hay, String word) {
        if (hay == null || word == null || word.trim().length() < 3) return false;
        return hay.toLowerCase(Locale.ROOT).contains(word.trim().toLowerCase(Locale.ROOT));
    }
}
