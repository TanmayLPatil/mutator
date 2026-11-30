package dev.elcampeon.mutator;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.*;
import java.util.List;

/** Suite tab: results table on top, request/response viewers below. */
public final class ResultsTab extends JPanel {

    public static final class Row {
        int id, run, status, len, deltaLen, groupSize;
        long ms;
        String rule, label, key, verdict, group;
        HttpRequestResponse rr;
    }

    private static final String[] COLS = {"#", "Run", "Rule", "Variant", "Status", "Len", "ΔLen", "ms", "Group", "Size", "Verdict"};
    private final List<Row> rows = new ArrayList<>();
    private final Map<Integer, Map<String, String>> groupNames = new HashMap<>();
    private final Map<Integer, Map<String, Integer>> groupCounts = new HashMap<>();
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final TableRowSorter<Model> sorter = new TableRowSorter<>(model);
    private final JLabel status = new JLabel("Ready. Right-click a request > Extensions > Mutator.");
    private final JCheckBox diffsOnly = new JCheckBox("Diffs only");
    private final HttpRequestEditor reqView;
    private final HttpResponseEditor respView;
    private final MontoyaApi api;
    private Runnable onStop = () -> { };

    public ResultsTab(MontoyaApi api) {
        super(new BorderLayout());
        this.api = api;
        reqView = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        respView = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        JButton stop = new JButton("Stop");
        stop.addActionListener(e -> onStop.run());
        JButton clear = new JButton("Clear");
        clear.addActionListener(e -> clear());
        JButton rules = new JButton("Open rules folder");
        rules.addActionListener(e -> openRules());
        diffsOnly.addActionListener(e -> applyFilter());

        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bar.add(stop); bar.add(clear); bar.add(diffsOnly); bar.add(rules); bar.add(status);

        table.setRowSorter(sorter);
        table.setAutoCreateRowSorter(false);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setDefaultRenderer(Object.class, new Renderer());
        table.setDefaultRenderer(Integer.class, new Renderer());
        table.setDefaultRenderer(Long.class, new Renderer());
        int[] widths = {45, 40, 130, 320, 55, 70, 65, 55, 55, 45, 65};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.getSelectionModel().addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) showSelected(); });
        table.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { popup(e); }
            @Override public void mouseReleased(MouseEvent e) { popup(e); }
        });

        JSplitPane viewers = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqView.uiComponent(), respView.uiComponent());
        viewers.setResizeWeight(0.5);
        JSplitPane main = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), viewers);
        main.setResizeWeight(0.5);
        add(bar, BorderLayout.NORTH);
        add(main, BorderLayout.CENTER);
    }

    public void setOnStop(Runnable r) { onStop = r; }

    public void status(String s) { SwingUtilities.invokeLater(() -> status.setText(s)); }

    public void add(Row r) {
        SwingUtilities.invokeLater(() -> {
            r.id = rows.size() + 1;
            Map<String, String> names = groupNames.computeIfAbsent(r.run, k -> new LinkedHashMap<>());
            Map<String, Integer> counts = groupCounts.computeIfAbsent(r.run, k -> new HashMap<>());
            r.group = names.computeIfAbsent(r.key, k ->
                    r.verdict.equals("ERR") ? "ERR"
                    : (r.verdict.equals("BASE") || r.verdict.equals("same")) ? "B" + nextIdx(names, "B")
                    : "G" + nextIdx(names, "G"));
            counts.merge(r.key, 1, Integer::sum);
            rows.add(r);
            model.fireTableRowsInserted(rows.size() - 1, rows.size() - 1);
            // refresh group sizes for this run (runs are sequential, so rows are contiguous)
            int first = rows.size() - 1;
            while (first > 0 && rows.get(first - 1).run == r.run) first--;
            for (int i = first; i < rows.size(); i++) rows.get(i).groupSize = counts.get(rows.get(i).key);
            model.fireTableRowsUpdated(first, rows.size() - 1);
        });
    }

    private static int nextIdx(Map<String, String> names, String prefix) {
        int n = 0;
        for (String v : names.values()) if (v.startsWith(prefix)) n++;
        return n;
    }

    private void clear() {
        rows.clear(); groupNames.clear(); groupCounts.clear();
        model.fireTableDataChanged();
        reqView.setRequest(null);
        respView.setResponse(null);
    }

    private void applyFilter() {
        sorter.setRowFilter(diffsOnly.isSelected() ? new RowFilter<>() {
            @Override public boolean include(Entry<? extends Model, ? extends Integer> e) {
                String v = rows.get(e.getIdentifier()).verdict;
                return v.equals("DIFF") || v.equals("ERR");
            }
        } : null);
    }

    private Row selected() {
        int v = table.getSelectedRow();
        return v < 0 ? null : rows.get(table.convertRowIndexToModel(v));
    }

    private void showSelected() {
        Row r = selected();
        if (r == null) return;
        reqView.setRequest(r.rr.request());
        respView.setResponse(r.rr.response()); // clears viewer when response is null (ERR)
    }

    private void popup(MouseEvent e) {
        if (!e.isPopupTrigger()) return;
        int at = table.rowAtPoint(e.getPoint());
        if (at >= 0 && !table.isRowSelected(at)) table.setRowSelectionInterval(at, at);
        if (table.getSelectedRowCount() == 0) return;
        JPopupMenu m = new JPopupMenu();
        JMenuItem rep = new JMenuItem("Send to Repeater");
        rep.addActionListener(a -> {
            for (int v : table.getSelectedRows()) {
                Row r = rows.get(table.convertRowIndexToModel(v));
                api.repeater().sendToRepeater(r.rr.request(), "M" + r.run + ":" + truncate(r.label, 20));
            }
        });
        m.add(rep);
        m.show(table, e.getX(), e.getY());
    }

    private void openRules() {
        try { Desktop.getDesktop().open(Rules.rulesDir().toFile()); }
        catch (Exception ex) { JOptionPane.showMessageDialog(this, "Rules folder: " + Rules.rulesDir()); }
    }

    /** Solid blend: alpha colours on opaque cells smear in some look-and-feels (Burp dark mode). */
    static Color blend(Color a, Color b, double k) {
        return new Color((int) (a.getRed() * (1 - k) + b.getRed() * k), (int) (a.getGreen() * (1 - k) + b.getGreen() * k), (int) (a.getBlue() * (1 - k) + b.getBlue() * k));
    }

    static String truncate(String s, int n) { return s.length() <= n ? s : s.substring(0, n) + "…"; }

    private final class Model extends AbstractTableModel {
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLS.length; }
        @Override public String getColumnName(int c) { return COLS[c]; }
        @Override public Class<?> getColumnClass(int c) {
            return switch (c) { case 0, 1, 4, 5, 6, 9 -> Integer.class; case 7 -> Long.class; default -> String.class; };
        }
        @Override public Object getValueAt(int i, int c) {
            Row r = rows.get(i);
            return switch (c) {
                case 0 -> r.id; case 1 -> r.run; case 2 -> r.rule; case 3 -> r.label; case 4 -> r.status;
                case 5 -> r.len; case 6 -> r.deltaLen; case 7 -> r.ms; case 8 -> r.group; case 9 -> r.groupSize;
                default -> r.verdict;
            };
        }
    }

    private final class Renderer extends DefaultTableCellRenderer {
        @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
            Component c = super.getTableCellRendererComponent(t, v, sel, focus, row, col);
            Row r = rows.get(t.convertRowIndexToModel(row));
            if (!sel) {
                c.setBackground(t.getBackground());
                c.setForeground(t.getForeground());
                if (r.verdict.equals("DIFF")) c.setBackground(blend(t.getBackground(), new Color(255, 150, 0), r.groupSize == 1 ? 0.45 : 0.22));
                else if (r.verdict.equals("ERR")) c.setBackground(blend(t.getBackground(), new Color(220, 50, 50), 0.3));
                else if (r.verdict.equals("BASE")) c.setForeground(Color.GRAY);
            }
            c.setFont(c.getFont().deriveFont(r.verdict.equals("DIFF") && r.groupSize == 1 ? Font.BOLD : Font.PLAIN));
            return c;
        }
    }
}