package com.github.jfoboss.pemchain.ui;

import com.github.jfoboss.pemchain.model.AnalyzedCertificate;
import com.github.jfoboss.pemchain.model.CertificateInfo;
import com.github.jfoboss.pemchain.model.ChainAnalysis;
import com.github.jfoboss.pemchain.model.ExtensionInfo;
import com.github.jfoboss.pemchain.model.KeyEntry;
import com.github.jfoboss.pemchain.model.PemDocument;
import com.github.jfoboss.pemchain.model.PemDocumentParser;
import com.github.jfoboss.pemchain.model.TrustValidationReport;
import com.intellij.icons.AllIcons;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.fileEditor.FileEditor;
import com.intellij.openapi.fileEditor.FileEditorState;
import com.intellij.openapi.fileEditor.FileEditorStateLevel;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.util.UserDataHolderBase;
import com.intellij.openapi.vfs.VfsUtilCore;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.openapi.vfs.VirtualFileManager;
import com.intellij.openapi.vfs.newvfs.BulkFileListener;
import com.intellij.openapi.vfs.newvfs.events.VFileContentChangeEvent;
import com.intellij.openapi.vfs.newvfs.events.VFileEvent;
import com.intellij.ui.JBColor;
import com.intellij.ui.SearchTextField;
import com.intellij.ui.components.JBLabel;
import com.intellij.ui.components.JBScrollPane;
import com.intellij.ui.table.JBTable;
import com.intellij.util.ui.JBUI;
import com.intellij.util.ui.tree.TreeUtil;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTree;
import javax.swing.ListSelectionModel;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreePath;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.Font;
import java.beans.PropertyChangeListener;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Locale;

final class PemFileEditor extends UserDataHolderBase implements FileEditor {
    private final Project project;
    private final VirtualFile file;
    private final JPanel root = new JPanel(new BorderLayout());
    private final JBLabel summaryLabel = new JBLabel();
    private final SearchTextField searchField = new SearchTextField();
    private final JTree tree = new JTree(new DefaultTreeModel(new DefaultMutableTreeNode("PEM")));
    private final JBTable detailsTable = new JBTable();
    private final JBTable dnsNamesTable = new JBTable();
    private final JBTable extensionsTable = new JBTable();
    private final JTextArea asn1Area = new JTextArea();
    private final JTabbedPane tabs = new JTabbedPane();

    private PemDocument document = new PemDocument(List.of(), List.of(), List.of());
    private ChainAnalysis analysis = ChainAnalysis.analyze(document);
    private TrustValidationReport trustReport;
    private Instant now = Instant.now();
    private boolean disposed;

    PemFileEditor(Project project, VirtualFile file) {
        this.project = project;
        this.file = file;
        configureUi();
        project.getMessageBus().connect(this).subscribe(VirtualFileManager.VFS_CHANGES, new BulkFileListener() {
            @Override
            public void after(@NotNull List<? extends VFileEvent> events) {
                for (VFileEvent event : events) {
                    if (event instanceof VFileContentChangeEvent && file.equals(event.getFile())) {
                        ApplicationManager.getApplication().invokeLater(() -> {
                            if (!disposed && file.isValid()) {
                                reload();
                            }
                        });
                        break;
                    }
                }
            }
        });
        reload();
    }

    private void configureUi() {
        root.setBorder(JBUI.Borders.empty(8));

        JButton reloadButton = new JButton("Reload", AllIcons.Actions.Refresh);
        reloadButton.setToolTipText("Parse the file again and rebuild certificate chains");
        reloadButton.addActionListener(event -> reload());
        JButton trustButton = new JButton("Check trust");
        trustButton.setToolTipText("Validate certificates against the IDE runtime, operating system or an external cacerts");
        trustButton.addActionListener(event ->
                new TrustValidationDialog(project, document, this::setTrustReport).show());

        JPanel headerActions = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.RIGHT, 8, 0));
        headerActions.add(trustButton);
        headerActions.add(reloadButton);
        JPanel header = new JPanel(new BorderLayout(8, 0));
        header.add(summaryLabel, BorderLayout.CENTER);
        header.add(headerActions, BorderLayout.EAST);

        searchField.getTextEditor().setToolTipText("Filter certificates by name, subject, issuer, serial number or SAN");
        searchField.setPreferredSize(new Dimension(420, searchField.getPreferredSize().height));
        searchField.addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent event) {
                rebuildTree();
            }

            @Override
            public void removeUpdate(DocumentEvent event) {
                rebuildTree();
            }

            @Override
            public void changedUpdate(DocumentEvent event) {
                rebuildTree();
            }
        });

        JPanel north = new JPanel(new BorderLayout(0, 8));
        north.add(header, BorderLayout.NORTH);
        north.add(searchField, BorderLayout.CENTER);
        root.add(north, BorderLayout.NORTH);

        tree.setRootVisible(false);
        tree.setShowsRootHandles(true);
        tree.setBorder(JBUI.Borders.empty(4));
        tree.addTreeSelectionListener(event -> showSelection());

        detailsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        detailsTable.setRowHeight(24);
        dnsNamesTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        dnsNamesTable.setRowHeight(24);
        extensionsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        extensionsTable.setRowHeight(24);
        asn1Area.setEditable(false);
        asn1Area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        asn1Area.setLineWrap(false);

        tabs.addTab("Details", new JBScrollPane(detailsTable));
        tabs.addTab("DNS names", new JBScrollPane(dnsNamesTable));
        tabs.addTab("Extensions", new JBScrollPane(extensionsTable));
        tabs.addTab("ASN.1", new JBScrollPane(asn1Area));

        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                new JBScrollPane(tree), tabs);
        splitPane.setResizeWeight(0.48);
        splitPane.setContinuousLayout(true);
        splitPane.setBorder(null);
        root.add(splitPane, BorderLayout.CENTER);
    }

    private void reload() {
        now = Instant.now();
        trustReport = null;
        try {
            String text = new String(VfsUtilCore.loadBytes(file), StandardCharsets.UTF_8);
            document = new PemDocumentParser().parse(text);
            analysis = ChainAnalysis.analyze(document);
            int certificateCount = document.getCertificates().size();
            int keyCount = document.getKeys().size();
            summaryLabel.setText("PEM · " + certificateCount + (certificateCount == 1 ? " certificate" : " certificates")
                    + " · " + keyCount + (keyCount == 1 ? " key" : " keys"));
        } catch (Exception exception) {
            String message = exception.getMessage() == null ? exception.getClass().getSimpleName() : exception.getMessage();
            document = new PemDocument(List.of(), List.of(), List.of("PEM parsing failed: " + message));
            analysis = ChainAnalysis.analyze(document);
            summaryLabel.setText("PEM · parsing failed");
        }
        tree.setCellRenderer(new PemTreeCellRenderer(analysis, now, trustReport));
        rebuildTree();
    }

    private void rebuildTree() {
        String query = searchField.getText().trim().toLowerCase(Locale.ROOT);
        DefaultMutableTreeNode modelRoot = new DefaultMutableTreeNode("PEM");
        for (int index : analysis.getRoots()) {
            DefaultMutableTreeNode child = certificateNode(index, query);
            if (child != null) {
                modelRoot.add(child);
            }
        }
        for (KeyEntry key : document.getKeys()) {
            if (query.isEmpty() || key.describe().toLowerCase(Locale.ROOT).contains(query)
                    || "private key".contains(query)) {
                modelRoot.add(new DefaultMutableTreeNode(PemNode.key(key)));
            }
        }
        for (String warning : document.getWarnings()) {
            if (query.isEmpty() || warning.toLowerCase(Locale.ROOT).contains(query)) {
                modelRoot.add(new DefaultMutableTreeNode(PemNode.message(PemNode.Kind.WARNING, warning)));
            }
        }
        tree.setModel(new DefaultTreeModel(modelRoot));
        for (int row = 0; row < tree.getRowCount(); row++) {
            tree.expandRow(row);
        }
        selectFirstCertificate(modelRoot);
    }

    private DefaultMutableTreeNode certificateNode(int index, String query) {
        AnalyzedCertificate entry = analysis.getCertificates().get(index);
        DefaultMutableTreeNode node = new DefaultMutableTreeNode(PemNode.certificate(index));
        boolean matches = query.isEmpty() || searchableCertificateText(entry).contains(query);

        for (int childIndex : entry.getChildren()) {
            DefaultMutableTreeNode child = certificateNode(childIndex, query);
            if (child != null) {
                node.add(child);
            }
        }
        for (String issue : entry.getIssues()) {
            if (query.isEmpty() || issue.toLowerCase(Locale.ROOT).contains(query)) {
                node.add(new DefaultMutableTreeNode(PemNode.message(PemNode.Kind.ISSUE, issue)));
            }
        }
        return matches || node.getChildCount() > 0 ? node : null;
    }

    private void setTrustReport(TrustValidationReport report) {
        trustReport = report;
        tree.setCellRenderer(new PemTreeCellRenderer(analysis, now, trustReport));
        tree.repaint();
        showSelection();
    }

    private static String searchableCertificateText(AnalyzedCertificate entry) {
        StringBuilder text = new StringBuilder();
        text.append(CertificateInfo.displayName(entry.getCertificate())).append(' ')
                .append(entry.getCertificate().getSubjectX500Principal().getName()).append(' ')
                .append(entry.getCertificate().getIssuerX500Principal().getName()).append(' ')
                .append(entry.getCertificate().getSerialNumber()).append(' ')
                .append(String.join(" ", CertificateInfo.subjectAlternativeNames(entry.getCertificate())));
        return text.toString().toLowerCase(Locale.ROOT);
    }

    private void selectFirstCertificate(DefaultMutableTreeNode modelRoot) {
        DefaultMutableTreeNode first = findFirstCertificate(modelRoot);
        if (first != null) {
            TreePath path = new TreePath(first.getPath());
            tree.setSelectionPath(path);
            tree.scrollPathToVisible(path);
        } else {
            tree.clearSelection();
            if (document.getWarnings().isEmpty()) {
                showMessage("No PEM certificates or private keys found.");
            } else {
                showMessage(String.join("\n", document.getWarnings()));
            }
        }
    }

    private static DefaultMutableTreeNode findFirstCertificate(DefaultMutableTreeNode node) {
        if (node.getUserObject() instanceof PemNode pemNode && pemNode.getKind() == PemNode.Kind.CERTIFICATE) {
            return node;
        }
        for (int index = 0; index < node.getChildCount(); index++) {
            DefaultMutableTreeNode result = findFirstCertificate((DefaultMutableTreeNode) node.getChildAt(index));
            if (result != null) {
                return result;
            }
        }
        return null;
    }

    private void showSelection() {
        Object selected = tree.getLastSelectedPathComponent();
        if (!(selected instanceof DefaultMutableTreeNode treeNode)
                || !(treeNode.getUserObject() instanceof PemNode node)) {
            return;
        }
        if (node.getKind() == PemNode.Kind.CERTIFICATE) {
            showCertificate(node.getCertificateIndex());
        } else if (node.getKind() == PemNode.Kind.KEY) {
            showKey(node.getKeyEntry());
        } else {
            showMessage(node.getText());
        }
    }

    private void showCertificate(int index) {
        AnalyzedCertificate entry = analysis.getCertificates().get(index);
        setTableRows(detailsTable, List.of("Field", "Value"),
                CertificateInfo.details(entry, analysis, now, trustReport).stream()
                .map(row -> new String[]{row.field(), row.value()})
                .toList());

        List<CertificateInfo.DomainName> domainNames = CertificateInfo.domainNames(entry.getCertificate());
        setTableRows(dnsNamesTable, List.of("Domain name", "Source", "Coverage"), domainNames.stream()
                .map(name -> new String[]{name.name(), name.source(), name.coverage()})
                .toList());
        dnsNamesTable.getEmptyText().setText("No DNS names recorded in this certificate");

        List<ExtensionInfo> extensions = CertificateInfo.extensions(entry.getCertificate());
        setTableRows(extensionsTable, List.of("Extension", "Critical", "OID", "Value"), extensions.stream()
                .map(extension -> new String[]{extension.getName(), extension.isCritical() ? "yes" : "no",
                        extension.getOid(), extension.getSummary()})
                .toList());
        extensionsTable.getEmptyText().setText("No X.509 extensions");
        asn1Area.setText(CertificateInfo.asn1Dump(entry.getCertificate()));
        asn1Area.setCaretPosition(0);
    }

    private void showKey(KeyEntry key) {
        List<CertificateInfo.Row> rows = List.of(
                new CertificateInfo.Row("Object", "Private key"),
                new CertificateInfo.Row("Format", key.getFormat()),
                new CertificateInfo.Row("Algorithm", key.getAlgorithm()),
                new CertificateInfo.Row("Key size", key.getKeySize() > 0 ? String.valueOf(key.getKeySize()) : "unknown"),
                new CertificateInfo.Row("Encrypted", key.isEncrypted() ? "yes" : "no"),
                new CertificateInfo.Row("Key material", "not displayed")
        );
        setTableRows(detailsTable, List.of("Field", "Value"), rows.stream()
                .map(row -> new String[]{row.field(), row.value()})
                .toList());
        setTableRows(dnsNamesTable, List.of("Domain name", "Source", "Coverage"), List.of());
        dnsNamesTable.getEmptyText().setText("Private keys do not have certificate DNS names");
        setTableRows(extensionsTable, List.of("Extension", "Critical", "OID", "Value"), List.of());
        extensionsTable.getEmptyText().setText("Private keys do not have X.509 extensions");
        asn1Area.setText("Private key ASN.1 and encoded key material are intentionally not displayed.");
    }

    private void showMessage(String message) {
        setTableRows(detailsTable, List.of("Field", "Value"),
                List.<String[]>of(new String[]{"PEM Chain Explorer", message == null ? "Select a certificate" : message}));
        setTableRows(dnsNamesTable, List.of("Domain name", "Source", "Coverage"), List.of());
        dnsNamesTable.getEmptyText().setText("Select a certificate to view its DNS names");
        setTableRows(extensionsTable, List.of("Extension", "Critical", "OID", "Value"), List.of());
        asn1Area.setText("");
    }

    private static void setTableRows(JBTable table, List<String> columns, List<String[]> rows) {
        javax.swing.table.DefaultTableModel model = new javax.swing.table.DefaultTableModel(
                columns.toArray(), 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        for (String[] row : rows) {
            model.addRow(row);
        }
        table.setModel(model);
        if (columns.size() > 1) {
            table.getColumnModel().getColumn(0).setPreferredWidth(180);
        }
    }

    @Override
    public @NotNull JComponent getComponent() {
        return root;
    }

    @Override
    public @Nullable JComponent getPreferredFocusedComponent() {
        return tree;
    }

    @Override
    public @NotNull String getName() {
        return "PEM";
    }

    @Override
    public void setState(@NotNull FileEditorState state) {
    }

    @Override
    public @NotNull FileEditorState getState(@NotNull FileEditorStateLevel level) {
        return FileEditorState.INSTANCE;
    }

    @Override
    public boolean isModified() {
        return false;
    }

    @Override
    public boolean isValid() {
        return file.isValid();
    }

    @Override
    public void addPropertyChangeListener(@NotNull PropertyChangeListener listener) {
    }

    @Override
    public void removePropertyChangeListener(@NotNull PropertyChangeListener listener) {
    }

    @Override
    public @Nullable VirtualFile getFile() {
        return file;
    }

    @Override
    public void dispose() {
        disposed = true;
    }
}
