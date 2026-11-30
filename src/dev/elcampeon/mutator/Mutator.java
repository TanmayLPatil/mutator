package dev.elcampeon.mutator;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;

import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Mutator v0.1 — right-click a request, fire your rulebook at one insertion point, read only the diffs. */
public final class Mutator implements BurpExtension {
    public static final String VERSION = "0.1.0";
    private MontoyaApi api;
    private ResultsTab tab;
    private Engine engine;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("Mutator " + VERSION);
        Rules.ensureDefaults(api.logging()::logToOutput);
        tab = new ResultsTab(api);
        engine = new Engine(api, tab);
        tab.setOnStop(engine::stop);
        api.userInterface().registerSuiteTab("Mutator", tab);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(engine::shutdown);
        api.logging().logToOutput("Mutator " + VERSION + " loaded. Rules: " + Rules.rulesDir());
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent e) {
            HttpRequest req;
            Optional<Range> sel = Optional.empty();
            if (e.messageEditorRequestResponse().isPresent()) {
                MessageEditorHttpRequestResponse me = e.messageEditorRequestResponse().get();
                req = me.requestResponse().request();
                if (me.selectionContext() == MessageEditorHttpRequestResponse.SelectionContext.REQUEST)
                    sel = me.selectionOffsets().filter(r -> r.endIndexExclusive() > r.startIndexInclusive());
            } else if (e.selectedRequestResponses().size() == 1) {
                req = e.selectedRequestResponses().get(0).request();
            } else {
                return List.of();
            }
            if (req == null || req.httpService() == null) return List.of();

            JMenu menu = new JMenu("Mutator");
            JMenuItem method = new JMenuItem("Method");
            method.addActionListener(a -> runMethod(req));
            menu.add(method);

            if (sel.isPresent()) {
                Range r = sel.get();
                List<String> errs = new ArrayList<>();
                JMenu selMenu = new JMenu("Selection");
                for (Rules.RuleFile f : Rules.loadAll(errs)) {
                    if (!"selection".equals(f.target)) continue;
                    JMenuItem it = new JMenuItem(f.name.replaceAll("\\.ya?ml$", ""));
                    it.addActionListener(a -> runSelection(req, r, f.name));
                    selMenu.add(it);
                }
                if (!errs.isEmpty()) {
                    for (String err : errs) api.logging().logToError("[rules] " + err);
                    if (selMenu.getItemCount() > 0) selMenu.addSeparator();
                    JMenuItem warn = new JMenuItem("⚠ " + errs.size() + " rule error(s) — see Errors");
                    warn.setEnabled(false);
                    selMenu.add(warn);
                }
                if (selMenu.getItemCount() > 0) menu.add(selMenu);
            }
            menu.addSeparator();
            JMenuItem open = new JMenuItem("Open rules folder");
            open.addActionListener(a -> {
                try { Desktop.getDesktop().open(Rules.rulesDir().toFile()); }
                catch (Exception ex) { JOptionPane.showMessageDialog(null, "Rules folder: " + Rules.rulesDir()); }
            });
            menu.add(open);
            return List.of(menu);
        }
    }

    private void runMethod(HttpRequest req) {
        List<String> errs = new ArrayList<>();
        List<Rules.RuleFile> files = Rules.loadAll(errs);
        List<Variants.Variant> vs = Variants.forMethod(req, files, errs);
        launch("method " + req.method() + " " + req.path(), req, vs, errs);
    }

    private void runSelection(HttpRequest req, Range r, String fileName) {
        List<String> errs = new ArrayList<>();
        Rules.RuleFile f = Rules.loadAll(errs).stream().filter(x -> x.name.equals(fileName)).findFirst().orElse(null);
        if (f == null) { report(errs, "Rule file " + fileName + " disappeared or failed to parse."); return; }
        List<Variants.Variant> vs = Variants.forSelection(req, r.startIndexInclusive(), r.endIndexExclusive(), f, errs);
        String sel = new String(req.toByteArray().getBytes(), r.startIndexInclusive(), r.endIndexExclusive() - r.startIndexInclusive(), StandardCharsets.UTF_8);
        launch(f.name + " on '" + ResultsTab.truncate(sel, 25) + "'", req, vs, errs);
    }

    private void launch(String title, HttpRequest req, List<Variants.Variant> vs, List<String> errs) {
        if (req == null || req.httpService() == null) {
            JOptionPane.showMessageDialog(tab, "Request has no target host configured.", "Mutator: blocked", JOptionPane.WARNING_MESSAGE);
            return;
        }
        Config cfg = Config.load(errs);
        for (String e : errs) api.logging().logToError("[rules] " + e);

        if (cfg.requireScope && !api.scope().isInScope(req.url())) {
            JOptionPane.showMessageDialog(tab, "Not in Burp scope:\n" + req.url() + "\n\nAdd it to Target > Scope first.", "Mutator: blocked", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (vs.isEmpty()) { report(errs, "No variants generated for " + title + "."); return; }
        if (vs.size() > cfg.maxRequestsPerClick) {
            api.logging().logToOutput("Mutator: " + vs.size() + " variants, capped to " + cfg.maxRequestsPerClick + " (max_requests_per_click)");
            vs = new ArrayList<>(vs.subList(0, cfg.maxRequestsPerClick));
        }
        engine.submit(title, req, vs, cfg, errs.size());
    }

    private void report(List<String> errs, String msg) {
        StringBuilder b = new StringBuilder(msg);
        for (String e : errs) b.append("\n- ").append(e);
        JOptionPane.showMessageDialog(tab, b.toString(), "Mutator", JOptionPane.INFORMATION_MESSAGE);
    }
}