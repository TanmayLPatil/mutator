package dev.elcampeon.mutator;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/** One run = baseline sends, then variants, all throttled on a single background thread. */
public final class Engine {
    private final MontoyaApi api;
    private final ResultsTab tab;
    private final ExecutorService exec = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "mutator-engine");
        t.setDaemon(true);
        return t;
    });
    private final AtomicInteger runs = new AtomicInteger();
    private volatile int cancelledUpTo = 0;
    private long lastSend;

    public Engine(MontoyaApi api, ResultsTab tab) { this.api = api; this.tab = tab; }

    public void stop() { cancelledUpTo = runs.get(); }
    public void shutdown() { cancelledUpTo = Integer.MAX_VALUE; exec.shutdownNow(); }

    private boolean isCancelled(int run) {
        return run <= cancelledUpTo || Thread.currentThread().isInterrupted();
    }

    public void submit(String title, HttpRequest base, List<Variants.Variant> variants, Config cfg, int ruleWarnings) {
        int run = runs.incrementAndGet();
        String warn = ruleWarnings > 0 ? " (" + ruleWarnings + " rule warning(s) — see Errors)" : "";
        tab.status("Run " + run + " queued: " + title + warn);
        exec.submit(() -> {
            try { execute(run, title, base, variants, cfg, warn); }
            catch (Throwable t) { tab.status("Run " + run + " failed: " + t); api.logging().logToError(t); }
        });
    }

    private void execute(int run, String title, HttpRequest base, List<Variants.Variant> variants, Config cfg, String warn) {
        if (isCancelled(run)) { tab.status("Run " + run + " cancelled"); return; }
        long gapMs = (long) (1000.0 / cfg.rps);
        int total = cfg.baselineSends + variants.size();

        // 1. Baseline: identical requests teach us what is naturally dynamic.
        List<HttpRequestResponse> baseRR = new ArrayList<>();
        List<Fingerprint.Resp> baseResp = new ArrayList<>();
        List<Integer> lens = new ArrayList<>();
        List<Long> baseMs = new ArrayList<>();
        for (int i = 0; i < cfg.baselineSends; i++) {
            Sent s = send(base, gapMs, run);
            if (s == null) { tab.status("Run " + run + " stopped during baseline"); return; }
            baseRR.add(s.rr);
            baseMs.add(s.ms);
            baseResp.add(toResp(s.rr.response()));
            if (s.rr.response() != null) lens.add(s.rr.response().body().length());
            tab.status("Run " + run + " [" + title + "]: baseline " + (i + 1) + "/" + cfg.baselineSends + warn);
        }
        if (isCancelled(run)) { tab.status("Run " + run + " stopped during baseline"); return; }

        Fingerprint fp = new Fingerprint();
        List<Fingerprint.Resp> okBase = baseResp.stream().filter(r -> r != null).toList();
        if (okBase.isEmpty()) { tab.status("Run " + run + ": baseline got no responses, aborting"); return; }
        fp.learn(okBase, lens);
        for (int i = 0; i < baseRR.size(); i++) {
            ResultsTab.Row r = row(run, "baseline", "original #" + (i + 1), baseRR.get(i), null, fp, true);
            r.ms = baseMs.get(i);
            tab.add(r);
        }
        String unstable = fp.baselineKeyCount() > 1 ? " (baseline unstable: " + fp.baselineKeyCount() + " shapes, expect noise)" : "";

        // 2. Variants.
        int sent = cfg.baselineSends, diffs = 0;
        for (Variants.Variant v : variants) {
            Sent s = send(v.req(), gapMs, run);
            if (s == null) { tab.status("Run " + run + " stopped at " + sent + "/" + total + ", " + diffs + " diffs"); return; }
            ResultsTab.Row r = row(run, v.rule(), v.label(), s.rr, v.payload(), fp, false);
            r.ms = s.ms;
            if (!r.verdict.equals("same")) diffs++;
            tab.add(r);
            sent++;
            tab.status("Run " + run + " [" + title + "]: " + sent + "/" + total + ", " + diffs + " diffs" + unstable + warn);
        }
        tab.status("Run " + run + " done [" + title + "]: " + sent + " sent, " + diffs + " diffs" + unstable + warn);
    }

    private record Sent(HttpRequestResponse rr, long ms) {}

    private Sent send(HttpRequest req, long gapMs, int run) {
        long target = lastSend + gapMs;
        while (true) {
            if (isCancelled(run)) return null;
            long wait = target - System.currentTimeMillis();
            if (wait <= 0) break;
            try { Thread.sleep(Math.min(wait, 50)); }
            catch (InterruptedException e) { Thread.currentThread().interrupt(); return null; }
        }
        if (isCancelled(run)) return null;
        lastSend = System.currentTimeMillis();
        long t0 = System.nanoTime();
        HttpRequestResponse rr = api.http().sendRequest(req);
        long ms = (System.nanoTime() - t0) / 1_000_000;
        try { ms = rr.timingData().map(t -> t.timeBetweenRequestSentAndEndOfResponse().toMillis()).orElse(ms); } catch (Throwable ignored) { }
        return new Sent(rr, ms);
    }

    private ResultsTab.Row row(int run, String rule, String label, HttpRequestResponse rr, String payload, Fingerprint fp, boolean baseline) {
        ResultsTab.Row r = new ResultsTab.Row();
        r.run = run; r.rule = rule; r.label = label; r.rr = rr;
        HttpResponse resp = rr.response();
        r.status = resp == null ? 0 : resp.statusCode();
        r.len = resp == null ? 0 : resp.body().length();
        r.deltaLen = r.len - fp.baselineLen();
        Fingerprint.Resp respObj = toResp(resp);
        String rawKey = fp.key(respObj, null);
        // Check unstripped key first so payloads like "null" or "GET" don't corrupt identical baseline bodies.
        r.key = (!baseline && respObj != null && fp.isBaseline(rawKey)) ? rawKey : fp.key(respObj, payload);
        r.verdict = baseline ? "BASE" : resp == null ? "ERR" : fp.isBaseline(r.key) ? "same" : "DIFF";
        return r;
    }

    static Fingerprint.Resp toResp(HttpResponse r) {
        if (r == null) return null;
        return new Fingerprint.Resp(r.statusCode(), r.headerValue("Content-Type"), r.headerValue("Location"),
                r.headerValue("Allow"), r.hasHeader("WWW-Authenticate"), r.hasHeader("Set-Cookie"), r.bodyToString());
    }
}