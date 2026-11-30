package dev.elcampeon.mutator;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.nio.charset.StandardCharsets;
import java.util.*;

/** Turns rules into concrete requests. One primitive per action; new tricks = new YAML, not new Java. */
public final class Variants {

    public record Variant(String rule, String label, HttpRequest req, String payload) {}

    public static List<Variant> forMethod(HttpRequest base, List<Rules.RuleFile> files, List<String> warn) {
        List<Variant> out = new ArrayList<>();
        for (Rules.RuleFile f : files) {
            if (!"method".equals(f.target)) continue;
            for (Rules.Rule r : f.rules) {
                List<String> methods = r.withMethod.isEmpty() ? List.of(base.method()) : r.withMethod;
                switch (r.action) {
                    case "set_method" -> {
                        for (String v : r.values)
                            if (!v.equals(base.method())) out.add(new Variant(r.id, v, base.withMethod(v), v));
                    }
                    case "override_header" -> {
                        for (String m : methods) for (String h : r.headers) for (String v : r.values)
                            out.add(new Variant(r.id, m + " + " + h + ": " + v,
                                    base.withMethod(m).withRemovedHeader(h).withAddedHeader(h, v), v));
                    }
                    case "add_query_param" -> {
                        for (String m : methods) for (String n : r.names) for (String v : r.values)
                            out.add(new Variant(r.id, m + " ?" + n + "=" + v,
                                    base.withMethod(m).withAddedParameters(HttpParameter.urlParameter(n, v)), v));
                    }
                    default -> warn.add(f.name + " " + r.id + ": action '" + r.action + "' not valid for target method");
                }
            }
        }
        return dedupe(out);
    }

    public static List<Variant> forSelection(HttpRequest base, int start, int end, Rules.RuleFile f, List<String> warn) {
        byte[] raw = base.toByteArray().getBytes();
        byte[] rawSel = Arrays.copyOfRange(raw, start, end);
        String sel = new String(rawSel, StandardCharsets.UTF_8);
        boolean inBody = start >= base.bodyOffset();
        List<Variant> out = new ArrayList<>();
        for (Rules.Rule r : f.rules) {
            if (!"replace_selection".equals(r.action)) {
                warn.add(f.name + " " + r.id + ": action '" + r.action + "' not valid for target selection");
                continue;
            }
            for (String tpl : r.values) {
                byte[] replacement = Payloads.expandBytes(tpl, rawSel);
                if (Arrays.equals(replacement, rawSel)) continue;
                String payload = Payloads.expand(tpl, sel);
                HttpRequest req = HttpRequest.httpRequest(base.httpService(), ByteArray.byteArray(Payloads.splice(raw, start, end, replacement)));
                if (inBody) req = req.withBody(req.body()); // fixes Content-Length
                out.add(new Variant(r.id, show(payload), req, payload));
            }
        }
        return dedupe(out);
    }

    static String show(String p) { return p.isEmpty() ? "(empty)" : p.replace("\r", "\\r").replace("\n", "\\n"); }

    static List<Variant> dedupe(List<Variant> in) {
        Set<String> seen = new HashSet<>();
        List<Variant> out = new ArrayList<>();
        for (Variant v : in) {
            String key = new String(v.req().toByteArray().getBytes(), StandardCharsets.ISO_8859_1);
            if (seen.add(key)) out.add(v);
        }
        return out;
    }
}