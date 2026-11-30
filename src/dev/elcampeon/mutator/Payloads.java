package dev.elcampeon.mutator;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Template expansion for replace_selection. Pure Java, no Burp dependency. */
public final class Payloads {

    private static final Pattern TOKEN = Pattern.compile("\\{(sel(?:_urlall|_dblurl|_upper|_lower)?)\\}");

    /**
     * Tokens: {sel} original selection, {sel_upper}, {sel_lower},
     * {sel_urlall} every byte %XX-encoded, {sel_dblurl} every byte %25XX-encoded.
     */
    public static String expand(String tpl, String sel) {
        Matcher m = TOKEN.matcher(tpl);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String rep = switch (m.group(1)) {
                case "sel_urlall" -> urlAll(sel.getBytes(StandardCharsets.UTF_8), false);
                case "sel_dblurl" -> urlAll(sel.getBytes(StandardCharsets.UTF_8), true);
                case "sel_upper" -> sel.toUpperCase(Locale.ROOT);
                case "sel_lower" -> sel.toLowerCase(Locale.ROOT);
                default -> sel;
            };
            m.appendReplacement(sb, Matcher.quoteReplacement(rep));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** Byte-safe expansion: UTF-8 for YAML literals, exact raw bytes preserved for {sel}. */
    public static byte[] expandBytes(String tpl, byte[] rawSel) {
        Matcher m = TOKEN.matcher(tpl);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int last = 0;
        String selStr = null;
        while (m.find()) {
            if (m.start() > last) {
                out.writeBytes(tpl.substring(last, m.start()).getBytes(StandardCharsets.UTF_8));
            }
            byte[] rep = switch (m.group(1)) {
                case "sel_urlall" -> urlAll(rawSel, false).getBytes(StandardCharsets.US_ASCII);
                case "sel_dblurl" -> urlAll(rawSel, true).getBytes(StandardCharsets.US_ASCII);
                case "sel_upper" -> {
                    if (selStr == null) selStr = new String(rawSel, StandardCharsets.UTF_8);
                    yield selStr.toUpperCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
                }
                case "sel_lower" -> {
                    if (selStr == null) selStr = new String(rawSel, StandardCharsets.UTF_8);
                    yield selStr.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
                }
                default -> rawSel;
            };
            out.writeBytes(rep);
            last = m.end();
        }
        if (last < tpl.length()) {
            out.writeBytes(tpl.substring(last).getBytes(StandardCharsets.UTF_8));
        }
        return out.toByteArray();
    }

    static String urlAll(byte[] bytes, boolean dbl) {
        StringBuilder b = new StringBuilder(bytes.length * (dbl ? 5 : 3));
        for (byte x : bytes) b.append(dbl ? "%25" : "%").append(String.format("%02X", x & 0xff));
        return b.toString();
    }

    /** Splice replacement bytes into raw request bytes. */
    public static byte[] splice(byte[] req, int start, int end, byte[] p) {
        byte[] out = new byte[req.length - (end - start) + p.length];
        System.arraycopy(req, 0, out, 0, start);
        System.arraycopy(p, 0, out, start, p.length);
        System.arraycopy(req, end, out, start + p.length, req.length - end);
        return out;
    }

    public static byte[] splice(byte[] req, int start, int end, String payload) {
        return splice(req, start, end, payload.getBytes(StandardCharsets.UTF_8));
    }
}