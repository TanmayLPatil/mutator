package dev.elcampeon.mutator;

import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.representer.Representer;
import org.yaml.snakeyaml.resolver.Resolver;

import java.io.InputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.function.Consumer;

/** Rulebook: ~/.mutator/rules/*.yaml. Re-read on every click, so edits apply instantly. */
public final class Rules {

    public static final class Rule {
        public String file, id, note, action;
        public List<String> tags = List.of(), values = List.of(), headers = List.of(), names = List.of(), withMethod = List.of();
    }

    public static final class RuleFile {
        public String name, target;
        public List<Rule> rules = new ArrayList<>();
    }

    private static final String[] DEFAULT_RULES = {"method.yaml", "path.yaml", "value.yaml"};

    public static Path home() { return Paths.get(System.getProperty("user.home"), ".mutator"); }
    public static Path rulesDir() { return home().resolve("rules"); }

    /** YAML loader where every scalar stays a string: no surprise ints, floats, nulls or booleans in payloads. */
    static Yaml yaml() {
        LoaderOptions lo = new LoaderOptions();
        lo.setAllowDuplicateKeys(false);
        lo.setMaxAliasesForCollections(25);
        lo.setNestingDepthLimit(20);
        lo.setCodePointLimit(1024 * 1024);
        DumperOptions d = new DumperOptions();
        Resolver allStrings = new Resolver() { @Override protected void addImplicitResolvers() { } };
        return new Yaml(new SafeConstructor(lo), new Representer(d), d, lo, allStrings);
    }

    /** Writes default files only when missing; never overwrites your edits. */
    public static void ensureDefaults(Consumer<String> log) {
        try {
            Files.createDirectories(rulesDir());
            for (String n : DEFAULT_RULES) copyIfMissing("/defaults/rules/" + n, rulesDir().resolve(n), log);
            copyIfMissing("/defaults/config.yaml", home().resolve("config.yaml"), log);
        } catch (Exception e) {
            log.accept("Could not create defaults: " + e);
        }
    }

    private static void copyIfMissing(String res, Path dst, Consumer<String> log) throws Exception {
        if (Files.exists(dst)) return;
        try (InputStream in = Rules.class.getResourceAsStream(res)) {
            if (in == null) { log.accept("Missing bundled resource " + res); return; }
            Files.copy(in, dst);
            log.accept("Created " + dst);
        }
    }

    public static List<RuleFile> loadAll(List<String> errors) {
        List<RuleFile> out = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(rulesDir(), "*.{yaml,yml}")) {
            List<Path> paths = new ArrayList<>();
            ds.forEach(paths::add);
            Collections.sort(paths);
            for (Path p : paths) {
                try (Reader r = Files.newBufferedReader(p, StandardCharsets.UTF_8)) {
                    RuleFile rf = parse(p.getFileName().toString(), yaml().load(r), errors);
                    if (rf != null) out.add(rf);
                } catch (Exception e) {
                    errors.add(p.getFileName() + ": " + e.getMessage());
                }
            }
        } catch (Exception e) {
            errors.add("Cannot read " + rulesDir() + ": " + e);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    static RuleFile parse(String name, Object doc, List<String> errors) {
        if (!(doc instanceof Map)) { errors.add(name + ": top level must be a map"); return null; }
        Map<String, Object> m = (Map<String, Object>) doc;
        RuleFile rf = new RuleFile();
        rf.name = name;
        rf.target = str(m.get("target"));
        if (!"method".equals(rf.target) && !"selection".equals(rf.target)) {
            errors.add(name + ": invalid or missing 'target' '" + rf.target + "' (expected 'method' or 'selection')");
            return null;
        }
        Object rules = m.get("rules");
        if (!(rules instanceof List)) { errors.add(name + ": 'rules' must be a list"); return null; }
        int i = 0;
        for (Object o : (List<Object>) rules) {
            i++;
            if (!(o instanceof Map)) { errors.add(name + " rule #" + i + ": must be a map"); continue; }
            Map<String, Object> rm = (Map<String, Object>) o;
            Rule r = new Rule();
            r.file = name;
            r.id = Optional.ofNullable(str(rm.get("id"))).orElse(name + "#" + i);
            r.note = str(rm.get("note"));
            r.action = str(rm.get("action"));
            r.tags = list(rm.get("tags"));
            r.values = list(rm.get("values"));
            r.headers = list(rm.get("headers"));
            r.names = list(rm.get("names"));
            r.withMethod = list(rm.get("with_method"));
            if (r.action == null) { errors.add(name + " " + r.id + ": missing 'action'"); continue; }
            rf.rules.add(r);
        }
        return rf;
    }

    static String str(Object o) { return o == null ? null : o.toString(); }

    @SuppressWarnings("unchecked")
    static List<String> list(Object o) {
        if (o == null) return List.of();
        if (o instanceof List) {
            List<String> out = new ArrayList<>();
            for (Object x : (List<Object>) o) out.add(x == null ? "" : x.toString());
            return out;
        }
        return List.of(o.toString());
    }
}