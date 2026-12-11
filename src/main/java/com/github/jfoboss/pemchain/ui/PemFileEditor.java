package com.github.jfoboss.pemchain.ui;

import com.github.jfoboss.pemchain.model.AnalyzedCertificate;
import com.github.jfoboss.pemchain.model.CertificateInfo;
import com.github.jfoboss.pemchain.model.ChainAnalysis;
import com.github.jfoboss.pemchain.model.CryptoDocumentLoader;
import com.github.jfoboss.pemchain.model.ExtensionInfo;
import com.github.jfoboss.pemchain.model.InfoItem;
import com.github.jfoboss.pemchain.model.KeyEntry;
import com.github.jfoboss.pemchain.model.LoadOptions;
import com.github.jfoboss.pemchain.model.PemDocument;
import com.github.jfoboss.pemchain.model.TrustValidationReport;
import com.intellij.icons.AllIcons;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.fileChooser.FileChooser;
import com.intellij.openapi.fileChooser.FileChooserDescriptor;
import com.intellij.openapi.fileChooser.FileChooserDescriptorFactory;
import com.intellij.openapi.fileEditor.FileEditor;
import com.intellij.openapi.fileEditor.FileEditorState;
import com.intellij.openapi.fileEditor.FileEditorStateLevel;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import com.intellij.openapi.util.UserDataHolderBase;
import com.intellij.openapi.vfs.VfsUtilCore;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.openapi.vfs.VirtualFileManager;
import com.intellij.openapi.vfs.newvfs.BulkFileListener;
import com.intellij.openapi.vfs.newvfs.events.VFileContentChangeEvent;
import com.intellij.openapi.vfs.newvfs.events.VFileEvent;
import com.intellij.ui.SearchTextField;
import com.intellij.ui.components.JBLabel;
import com.intellij.ui.components.JBScrollPane;
import com.intellij.ui.table.JBTable;
import com.intellij.util.ui.JBUI;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JPanel;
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
import java.awt.FlowLayout;
import java.awt.Font;
import java.beans.PropertyChangeListener;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

final class PemFileEditor extends UserDataHolderBase implements FileEditor {
    /** Signature file extensions whose data file is usually the same name without the extension. */
    private static final Set<String> DETACHED_SIGNATURE_EXTENSIONS = Set.of("sig", "sgn", "p7s", "sign", "cms");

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
    private final JButton passwordButton = new JButton("Enter password…");
    private final JButton dataFileButton = new JButton("Verify with data file…");
    private final JButton extractButton = new JButton("Save signed content…");

    private PemDocument document = new PemDocument(List.of(), List.of(), List.of());
    private ChainAnalysis analysis = ChainAnalysis.analyze(document);
    private TrustValidationReport trustReport;
    private Instant now = Instant.now();
    private boolean disposed;
    /** Kept in memory only for this editor; never persisted. */
    private char[] password;
    /** A data file chosen by the user for a detached signature; otherwise a sibling file is used. */
    private VirtualFile chosenDataFile;
    private String selectedIdentity;
    /** Data file used for the current detached-signature check; its changes trigger a reload too. */
    private volatile VirtualFile watchedDataFile;

    PemFileEditor(Project project, VirtualFile file) {
        this.project = project;
        this.file = file;
        configureUi();
        project.getMessageBus().connect(this).subscribe(VirtualFileManager.VFS_CHANGES, new BulkFileListener() {
            @Override
            public void after(@NotNull List<? extends VFileEvent> events) {
                for (VFileEvent event : events) {
                    if (event instanceof VFileContentChangeEvent && (file.equals(event.getFile())
                            || (event.getFile() != null && event.getFile().equals(watchedDataFile)))) {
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
        passwordButton.setToolTipText("Password of the PKCS#12 or key store file; kept in memory for this editor only");
        passwordButton.addActionListener(event -> askPassword());
        dataFileButton.setToolTipText("Choose the signed file to check the content of a detached signature");
        dataFileButton.addActionListener(event -> chooseDataFile());
        extractButton.setToolTipText("Save the document embedded in this signature to a file");
        extractButton.addActionListener(event -> saveEmbeddedContent());

        JPanel headerActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        headerActions.add(passwordButton);
        headerActions.add(dataFileButton);
        headerActions.add(extractButton);
        headerActions.add(trustButton);
        headerActions.add(reloadButton);
        JPanel header = new JPanel(new BorderLayout(8, 0));
        header.add(summaryLabel, BorderLayout.CENTER);
        header.add(headerActions, BorderLayout.EAST);

        searchField.getTextEditor().setToolTipText(
                "Filter by name, subject, issuer, serial number, SAN, alias or signer");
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
        tree.addTreeSelectionListener(event -> {
            if (tree.getLastSelectedPathComponent() instanceof DefaultMutableTreeNode treeNode
                    && treeNode.getUserObject() instanceof PemNode node) {
                selectedIdentity = node.identity();
            }
            showSelection();
        });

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
            byte[] bytes = VfsUtilCore.loadBytes(file);
            LoadOptions options = new LoadOptions(password, null, null);
            VirtualFile dataFile = dataFile();
            watchedDataFile = null;
            if (dataFile != null) {
                options = options.withDetachedContent(VfsUtilCore.loadBytes(dataFile), dataFile.getName());
            }
            document = new CryptoDocumentLoader().load(bytes, options);
            watchedDataFile = document.isDetachedSignature() ? dataFile : null;
            analysis = ChainAnalysis.analyze(document);
            summaryLabel.setText(summary(document));
        } catch (Exception exception) {
            String message = exception.getMessage() == null ? exception.getClass().getSimpleName() : exception.getMessage();
            document = new PemDocument(List.of(), List.of(), List.of("Parsing failed: " + message));
            analysis = ChainAnalysis.analyze(document);
            summaryLabel.setText("Parsing failed");
        }
        passwordButton.setVisible(document.canUsePassword());
        passwordButton.setText(document.getPasswordState() == PemDocument.PasswordState.REJECTED
                ? "Wrong password, try again…" : "Enter password…");
        dataFileButton.setVisible(document.isDetachedSignature());
        extractButton.setVisible(document.getEmbeddedContent() != null);
        tree.setCellRenderer(new PemTreeCellRenderer(analysis, document, now, trustReport));
        rebuildTree();
    }

    private static String summary(PemDocument document) {
        int certificateCount = document.getCertificates().size();
        int keyCount = document.getKeys().size();
        long signerCount = document.getItems().stream().filter(item -> item.kind() == InfoItem.Kind.SIGNER).count();
        StringBuilder text = new StringBuilder(document.getFormat());
        text.append(" · ").append(certificateCount).append(certificateCount == 1 ? " certificate" : " certificates");
        if (keyCount > 0 || document.getFormat().equals("PEM")) {
            text.append(" · ").append(keyCount).append(keyCount == 1 ? " key" : " keys");
        }
        if (signerCount > 0) {
            text.append(" · ").append(signerCount).append(signerCount == 1 ? " signer" : " signers");
        }
        if (document.getPasswordState() == PemDocument.PasswordState.REQUIRED) {
            text.append(" · password required");
        } else if (document.getPasswordState() == PemDocument.PasswordState.REJECTED) {
            text.append(" · wrong password");
        }
        return text.toString();
    }

    /** The user's choice, otherwise "name.ext" next to "name.ext.sig" for a detached signature file. */
    private @Nullable VirtualFile dataFile() {
        if (chosenDataFile != null) {
            return chosenDataFile.isValid() ? chosenDataFile : null;
        }
        String extension = file.getExtension();
        VirtualFile parent = file.getParent();
        if (extension == null || parent == null
                || !DETACHED_SIGNATURE_EXTENSIONS.contains(extension.toLowerCase(Locale.ROOT))) {
            return null;
        }
        VirtualFile sibling = parent.findChild(file.getNameWithoutExtension());
        return sibling != null && !sibling.isDirectory() && sibling.getLength() <= PemFiles.MAX_DATA_FILE_SIZE
                ? sibling : null;
    }

    private void askPassword() {
        String entered = Messages.showPasswordDialog(project,
                "Password for " + file.getName() + " (kept in memory for this editor only):",
                "PEM Chain Explorer", Messages.getQuestionIcon());
        if (entered == null) {
            return;
        }
        if (password != null) {
            java.util.Arrays.fill(password, '\0');
        }
        password = entered.toCharArray();
        selectedIdentity = null;
        reload();
    }

    private void chooseDataFile() {
        FileChooserDescriptor descriptor = FileChooserDescriptorFactory.createSingleFileDescriptor()
                .withTitle("Select the Signed File")
                .withDescription("The original data of the detached signature " + file.getName());
        FileChooser.chooseFile(descriptor, project, file.getParent(), chosen -> {
            if (chosen.getLength() > PemFiles.MAX_DATA_FILE_SIZE) {
                Messages.showErrorDialog(project, chosen.getName() + " is too large to verify here.", "PEM Chain Explorer");
                return;
            }
            chosenDataFile = chosen;
            reload();
        });
    }

    private void saveEmbeddedContent() {
        byte[] content = document.getEmbeddedContent();
        if (content == null) {
            return;
        }
        FileChooserDescriptor descriptor = FileChooserDescriptorFactory.createSingleFolderDescriptor()
                .withTitle("Save Signed Content To")
                .withDescription("The embedded document is saved as " + extractedName(file.getName()));
        FileChooser.chooseFile(descriptor, project, file.getParent(), folder -> {
            try {
                Path directory = Path.of(folder.getPath());
                Path target = uniqueTarget(directory, extractedName(file.getName()));
                Files.write(target, content);
                folder.refresh(true, false);
                Messages.showInfoMessage(project, "Saved " + content.length + " bytes to " + target, "PEM Chain Explorer");
            } catch (IOException | RuntimeException exception) {
                Messages.showErrorDialog(project, "Unable to save the signed content: " + exception.getMessage(),
                        "PEM Chain Explorer");
            }
        });
    }

    /** "contract.pdf.p7m" → "contract.pdf"; "message.p7m" → "message.p7m.content". */
    static String extractedName(String signatureName) {
        int dot = signatureName.lastIndexOf('.');
        String base = dot > 0 ? signatureName.substring(0, dot) : signatureName;
        return base.contains(".") ? base : signatureName + ".content";
    }

    private static Path uniqueTarget(Path directory, String name) {
        Path target = directory.resolve(name);
        int dot = name.lastIndexOf('.');
        for (int counter = 1; Files.exists(target); counter++) {
            target = directory.resolve(dot > 0
                    ? name.substring(0, dot) + " (" + counter + ")" + name.substring(dot)
                    : name + " (" + counter + ")");
        }
        return target;
    }

    private void rebuildTree() {
        String query = searchField.getText().trim().toLowerCase(Locale.ROOT);
        DefaultMutableTreeNode modelRoot = new DefaultMutableTreeNode("PEM");
        for (InfoItem item : document.getItems()) {
            if (query.isEmpty() || searchableItemText(item).contains(query)) {
                modelRoot.add(new DefaultMutableTreeNode(PemNode.item(item)));
            }
        }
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
        String previousSelection = selectedIdentity;
        tree.setModel(new DefaultTreeModel(modelRoot));
        for (int row = 0; row < tree.getRowCount(); row++) {
            tree.expandRow(row);
        }
        selectInitialNode(modelRoot, query, previousSelection);
    }

    private DefaultMutableTreeNode certificateNode(int index, String query) {
        AnalyzedCertificate entry = analysis.getCertificates().get(index);
        DefaultMutableTreeNode node = new DefaultMutableTreeNode(PemNode.certificate(index));
        boolean matches = query.isEmpty() || certificateMatches(index, query);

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

    private boolean certificateMatches(int index, String query) {
        if (query.isEmpty()) {
            return true;
        }
        String source = index < document.getCertificates().size() ? document.getCertificates().get(index).getSource() : null;
        return searchableCertificateText(analysis.getCertificates().get(index)).contains(query)
                || (source != null && source.toLowerCase(Locale.ROOT).contains(query));
    }

    private void setTrustReport(TrustValidationReport report) {
        trustReport = report;
        tree.setCellRenderer(new PemTreeCellRenderer(analysis, document, now, trustReport));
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

    private static String searchableItemText(InfoItem item) {
        StringBuilder text = new StringBuilder(item.title()).append(' ').append(item.subtitle());
        for (CertificateInfo.Row row : item.rows()) {
            text.append(' ').append(row.value());
        }
        return text.toString().toLowerCase(Locale.ROOT);
    }

    /**
     * Keeps the previous selection when it is still visible. Otherwise prefers what users open the
     * file for: the first signer of a signature, then the end-entity certificate (which carries the
     * DNS names), never just the first tree node, which is the top CA of a chain.
     */
    private void selectInitialNode(DefaultMutableTreeNode modelRoot, String query, String previousSelection) {
        List<DefaultMutableTreeNode> nodes = new ArrayList<>();
        collect(modelRoot, nodes);
        DefaultMutableTreeNode target = null;
        if (previousSelection != null) {
            // Keep it only if it matches the filter itself, not merely as the parent of a match.
            target = nodes.stream()
                    .filter(node -> ((PemNode) node.getUserObject()).identity().equals(previousSelection))
                    .filter(node -> ((PemNode) node.getUserObject()).getKind() != PemNode.Kind.CERTIFICATE
                            || certificateMatches(((PemNode) node.getUserObject()).getCertificateIndex(), query))
                    .findFirst().orElse(null);
        }
        if (target == null) {
            target = nodes.stream()
                    .filter(node -> ((PemNode) node.getUserObject()).getKind() == PemNode.Kind.ITEM
                            && ((PemNode) node.getUserObject()).getItem().kind() == InfoItem.Kind.SIGNER)
                    .findFirst().orElse(null);
        }
        if (target == null) {
            List<Integer> candidates = new ArrayList<>();
            for (DefaultMutableTreeNode node : nodes) {
                PemNode pemNode = (PemNode) node.getUserObject();
                if (pemNode.getKind() == PemNode.Kind.CERTIFICATE && certificateMatches(pemNode.getCertificateIndex(), query)) {
                    candidates.add(pemNode.getCertificateIndex());
                }
            }
            int preferred = analysis.preferredCertificate(candidates);
            target = nodes.stream()
                    .filter(node -> ((PemNode) node.getUserObject()).getKind() == PemNode.Kind.CERTIFICATE
                            && ((PemNode) node.getUserObject()).getCertificateIndex() == preferred)
                    .findFirst().orElse(null);
        }
        if (target == null) {
            target = nodes.stream()
                    .filter(node -> ((PemNode) node.getUserObject()).getKind() == PemNode.Kind.ITEM
                            || ((PemNode) node.getUserObject()).getKind() == PemNode.Kind.KEY)
                    .findFirst().orElse(null);
        }

        if (target != null) {
            TreePath path = new TreePath(target.getPath());
            tree.setSelectionPath(path);
            tree.scrollPathToVisible(path);
        } else {
            tree.clearSelection();
            if (document.getWarnings().isEmpty()) {
                showMessage(query.isEmpty() ? "No certificates or private keys found." : "Nothing matches the filter.");
            } else {
                showMessage(String.join("\n", document.getWarnings()));
            }
        }
    }

    private static void collect(DefaultMutableTreeNode node, List<DefaultMutableTreeNode> result) {
        if (node.getUserObject() instanceof PemNode) {
            result.add(node);
        }
        for (int index = 0; index < node.getChildCount(); index++) {
            collect((DefaultMutableTreeNode) node.getChildAt(index), result);
        }
    }

    private void showSelection() {
        Object selected = tree.getLastSelectedPathComponent();
        if (!(selected instanceof DefaultMutableTreeNode treeNode)
                || !(treeNode.getUserObject() instanceof PemNode node)) {
            return;
        }
        switch (node.getKind()) {
            case CERTIFICATE -> showCertificate(node.getCertificateIndex());
            case KEY -> showKey(node.getKeyEntry());
            case ITEM -> showItem(node.getItem());
            default -> showMessage(node.getText());
        }
    }

    private void showCertificate(int index) {
        AnalyzedCertificate entry = analysis.getCertificates().get(index);
        List<CertificateInfo.Row> rows = new ArrayList<>();
        String source = index < document.getCertificates().size() ? document.getCertificates().get(index).getSource() : null;
        if (source != null) {
            rows.add(new CertificateInfo.Row("Found in", source));
        }
        rows.addAll(CertificateInfo.details(entry, analysis, now, trustReport));
        setTableRows(detailsTable, List.of("Field", "Value"), rows.stream()
                .map(row -> new String[]{row.field(), row.value()})
                .toList());
        showCertificateTabs(entry);
        asn1Area.setText(CertificateInfo.asn1Dump(entry.getCertificate()));
        asn1Area.setCaretPosition(0);
    }

    private void showCertificateTabs(AnalyzedCertificate entry) {
        List<CertificateInfo.DomainName> domainNames = CertificateInfo.domainNames(entry.getCertificate());
        setTableRows(dnsNamesTable, List.of("Domain name", "Source", "Coverage"), domainNames.stream()
                .map(name -> new String[]{name.name(), name.source(), name.coverage()})
                .toList());
        dnsNamesTable.getEmptyText().setText(entry.getCertificate().getBasicConstraints() >= 0
                ? "CA certificate: DNS names are listed in end-entity (leaf) certificates"
                : "No DNS names recorded in this certificate");

        List<ExtensionInfo> extensions = CertificateInfo.extensions(entry.getCertificate());
        setTableRows(extensionsTable, List.of("Extension", "Critical", "OID", "Value"), extensions.stream()
                .map(extension -> new String[]{extension.getName(), extension.isCritical() ? "yes" : "no",
                        extension.getOid(), extension.getSummary()})
                .toList());
        extensionsTable.getEmptyText().setText("No X.509 extensions");
    }

    private void showItem(InfoItem item) {
        setTableRows(detailsTable, List.of("Field", "Value"), item.rows().stream()
                .map(row -> new String[]{row.field(), row.value()})
                .toList());
        if (item.certificateIndex() >= 0 && item.certificateIndex() < analysis.getCertificates().size()) {
            showCertificateTabs(analysis.getCertificates().get(item.certificateIndex()));
        } else {
            setTableRows(dnsNamesTable, List.of("Domain name", "Source", "Coverage"), List.of());
            dnsNamesTable.getEmptyText().setText("Select a certificate to view its DNS names");
            setTableRows(extensionsTable, List.of("Extension", "Critical", "OID", "Value"), List.of());
            extensionsTable.getEmptyText().setText("Select a certificate to view its X.509 extensions");
        }
        asn1Area.setText(item.asn1() == null ? "" : item.asn1());
        asn1Area.setCaretPosition(0);
    }

    private void showKey(KeyEntry key) {
        List<CertificateInfo.Row> rows = new ArrayList<>();
        rows.add(new CertificateInfo.Row("Object", key.getFormat().contains("secret") ? "Secret key" : "Private key"));
        rows.add(new CertificateInfo.Row("Format", key.getFormat()));
        rows.add(new CertificateInfo.Row("Algorithm", key.getAlgorithm()));
        rows.add(new CertificateInfo.Row("Key size", key.getKeySize() > 0 ? String.valueOf(key.getKeySize()) : "unknown"));
        rows.add(new CertificateInfo.Row("Encrypted", key.isEncrypted() ? "yes" : "no"));
        rows.addAll(key.getAttributes());
        rows.add(new CertificateInfo.Row("Key material", "not displayed"));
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
        return PemFiles.isTextExtension(file) ? "PEM" : "Certificates";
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
        if (password != null) {
            java.util.Arrays.fill(password, '\0');
            password = null;
        }
    }
}
