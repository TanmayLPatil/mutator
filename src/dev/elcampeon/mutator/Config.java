package dev.elcampeon.mutator;

import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** ~/.mutator/config.yaml, re-read on every run. */
public final class Config {
    public double rps = 5;
    public int maxRequestsPerClick = 150;
    public int baselineSends = 3;
    public boolean requireScope = true;

    @SuppressWarnings("unchecked")
    public static Config load(List<String> errors) {
        Config c = new Config();
        Path p = Rules.home().resolve("config.yaml");
        if (!Files.exists(p)) return c;
        try (Reader r = Files.newBufferedReader(p, StandardCharsets.UTF_8)) {
            Object doc = Rules.yaml().load(r);
            if (!(doc instanceof Map)) {
                errors.add("config.yaml: top level must be a map (using defaults)");
                return c;
            }
            Map<String, Object> m = (Map<String, Object>) doc;

            if (m.get("rps") != null) {
                try {
                    double v = Double.parseDouble(m.get("rps").toString().trim());
                    if (!Double.isFinite(v) || v <= 0) throw new IllegalArgumentException("must be > 0");
                    c.rps = Math.max(0.2, v);
                } catch (Exception e) {
                    errors.add("config.yaml: invalid rps '" + m.get("rps") + "' (using " + c.rps + ")");
                }
            }
            if (m.get("max_requests_per_click") != null) {
                try {
                    c.maxRequestsPerClick = Math.max(1, Integer.parseInt(m.get("max_requests_per_click").toString().trim()));
                } catch (Exception e) {
                    errors.add("config.yaml: invalid max_requests_per_click '" + m.get("max_requests_per_click") + "' (using " + c.maxRequestsPerClick + ")");
                }
            }
            if (m.get("baseline_sends") != null) {
                try {
                    c.baselineSends = Math.max(2, Integer.parseInt(m.get("baseline_sends").toString().trim()));
                } catch (Exception e) {
                    errors.add("config.yaml: invalid baseline_sends '" + m.get("baseline_sends") + "' (using " + c.baselineSends + ")");
                }
            }
            if (m.get("require_scope") != null) {
                String v = m.get("require_scope").toString().trim().toLowerCase(Locale.ROOT);
                if ("true".equals(v)) c.requireScope = true;
                else if ("false".equals(v)) c.requireScope = false;
                else errors.add("config.yaml: invalid require_scope '" + m.get("require_scope") + "' (expected true/false; defaulting to true)");
            }
        } catch (Exception e) {
            errors.add("config.yaml: " + e.getMessage() + " (using defaults)");
        }
        return c;
    }
}