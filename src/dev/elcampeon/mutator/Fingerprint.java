package dev.elcampeon.mutator;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Learns what changes naturally between identical requests (baseline), strips it,
 * and turns each response into a short key. Same key as baseline = boring. Different = look.
 * Pure Java, no Burp dependency.
 */
public final class Fingerprint {

    /** Minimal response view so this class stays testable outside Burp. */
    public record Resp(int status, String contentType, String location, String allow,
                       boolean wwwAuth, boolean setCookie, String body) {}

    private static final Pattern[] VOLATILE = {
        Pattern.compile("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), // uuid
        Pattern.compile("(?i)\\b[0-9a-f]{16,}\\b"),                                          // hex ids / hashes
        Pattern.compile("[A-Za-z0-9+/_\\-]{24,}={0,2}"),                                     // tokens / base64
        Pattern.compile("\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(\\.\\d+)?(Z|[+-]\\d{2}:?\\d{2})?"), // iso time
        Pattern.compile("\\b\\d{9,}\\b"),                                                   // epoch-ish numbers
    };
    private static final int MAX_BODY = 300_000;

    private static final Pattern CHUNK = Pattern.compile("[A-Za-z0-9_]+|[^A-Za-z0-9_]+");

    private final Set<String> dynamicTokens = new HashSet<>();   // fallback: token values that varied
    private final Set<Integer> dynamicPos = new HashSet<>();     // primary: token positions that varied
    private int templateLen = -1;                                // token count when baselines align, else -1
    private final Set<String> baselineKeys = new LinkedHashSet<>();
    private int baselineLen;

    public void learn(List<Resp> baselines, List<Integer> lengths) {
        if (baselines == null || baselines.isEmpty()) return;
        List<List<String>> seqs = new ArrayList<>();
        for (Resp r : baselines) seqs.add(chunks(regexNorm(cap(r.body()))));
        // Positional: same shape every time -> mask the slots that changed (catches never-seen ids like req-r9).
        int n = seqs.get(0).size();
        boolean aligned = seqs.stream().allMatch(q -> q.size() == n);
        if (aligned) {
            templateLen = n;
            for (int i = 0; i < n; i++) {
                String first = seqs.get(0).get(i);
                for (List<String> q : seqs) if (!q.get(i).equals(first)) { dynamicPos.add(i); break; }
            }
        }
        // Identity fallback for responses whose token count shifts.
        List<Map<String, Integer>> counts = new ArrayList<>();
        Set<String> all = new HashSet<>();
        for (List<String> q : seqs) {
            Map<String, Integer> c = new HashMap<>();
            for (String t : q) if (isWord(t)) c.merge(t, 1, Integer::sum);
            counts.add(c);
            all.addAll(c.keySet());
        }
        for (String t : all) {
            Integer first = counts.get(0).get(t);
            for (Map<String, Integer> c : counts) if (!Objects.equals(first, c.get(t))) { dynamicTokens.add(t); break; }
        }
        for (Resp r : baselines) baselineKeys.add(key(r, null));
        List<Integer> l = lengths == null ? List.of() : new ArrayList<>(lengths);
        Collections.sort(l);
        baselineLen = l.isEmpty() ? 0 : l.get(l.size() / 2);
    }

    static List<String> chunks(String s) {
        List<String> out = new ArrayList<>();
        Matcher m = CHUNK.matcher(s);
        while (m.find()) out.add(m.group());
        return out;
    }

    static boolean isWord(String t) { return !t.isEmpty() && (Character.isLetterOrDigit(t.charAt(0)) || t.charAt(0) == '_'); }

    static String cap(String b) { return b == null ? "" : b.length() > MAX_BODY ? b.substring(0, MAX_BODY) : b; }

    public boolean isBaseline(String key) { return baselineKeys.contains(key); }
    public int baselineKeyCount() { return baselineKeys.size(); }
    public int baselineLen() { return baselineLen; }

    public String key(Resp r, String payload) {
        if (r == null) return "NO-RESPONSE";
        String body = stripPayload(cap(r.body()), payload);
        String loc = regexNorm(stripPayload(Optional.ofNullable(r.location()).orElse(""), payload));
        String norm = mask(regexNorm(body));
        return r.status() + "|" + ctype(r.contentType()) + "|" + loc + "|" + Optional.ofNullable(r.allow()).orElse("")
                + "|" + (r.wwwAuth() ? "A" : "") + (r.setCookie() ? "C" : "") + "|" + sha(norm);
    }

    static String regexNorm(String s) {
        for (Pattern p : VOLATILE) s = p.matcher(s).replaceAll("~");
        return s;
    }

    private String mask(String s) {
        List<String> q = chunks(s);
        boolean positional = q.size() == templateLen;
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < q.size(); i++) {
            String t = q.get(i);
            boolean dyn = positional ? dynamicPos.contains(i) : isWord(t) && dynamicTokens.contains(t);
            b.append(dyn ? "~" : t);
        }
        return b.toString();
    }

    /** Reflected payloads would make every response unique; remove raw, URL-encoded, HTML- and JSON-escaped forms. */
    static String stripPayload(String s, String payload) {
        if (payload == null || payload.length() < 3) return s;
        Set<String> forms = new LinkedHashSet<>();
        forms.add(payload);
        String urlPlus = URLEncoder.encode(payload, StandardCharsets.UTF_8);
        forms.add(urlPlus);
        forms.add(urlPlus.replace("+", "%20"));
        String htmlBase = payload.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
        forms.add(htmlBase);
        forms.add(htmlBase.replace("'", "&#39;"));
        forms.add(htmlBase.replace("'", "&#x27;"));
        forms.add(payload.replace("\\", "\\\\").replace("\"", "\\\"").replace("/", "\\/"));
        for (String f : forms) if (!f.isEmpty()) s = s.replace(f, "~P~");
        return s;
    }

    static String ctype(String ct) {
        if (ct == null) return "";
        int i = ct.indexOf(';');
        return (i >= 0 ? ct.substring(0, i) : ct).trim().toLowerCase(Locale.ROOT);
    }

    static String sha(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-1").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 5; i++) b.append(String.format("%02x", d[i]));
            return b.toString();
        } catch (Exception e) {
            return Integer.toHexString(s.hashCode());
        }
    }
}