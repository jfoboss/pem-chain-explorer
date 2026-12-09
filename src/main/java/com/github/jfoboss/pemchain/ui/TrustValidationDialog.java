package com.github.jfoboss.pemchain.ui;

import com.github.jfoboss.pemchain.model.CertificateInfo;
import com.github.jfoboss.pemchain.model.PemDocument;
import com.github.jfoboss.pemchain.model.TrustStoreService;
import com.github.jfoboss.pemchain.model.TrustValidationReport;
import com.github.jfoboss.pemchain.model.TrustValidationResult;
import com.github.jfoboss.pemchain.model.TrustValidationService;
import com.intellij.openapi.fileChooser.FileChooser;
import com.intellij.openapi.fileChooser.FileChooserDescriptor;
import com.intellij.openapi.fileChooser.FileChooserDescriptorFactory;
import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.progress.Task;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.DialogWrapper;
import com.intellij.ui.JBColor;
import com.intellij.ui.components.JBLabel;
import com.intellij.ui.components.JBPasswordField;
import com.intellij.ui.components.JBScrollPane;
import com.intellij.ui.components.JBTextField;
import com.intellij.ui.table.JBTable;
import com.intellij.util.ui.FormBuilder;
import com.intellij.util.ui.JBUI;
import com.intellij.util.ui.UIUtil;
import org.jetbrains.annotations.NotNull;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

final class TrustValidationDialog extends DialogWrapper {
    private final Project project;
    private final PemDocument document;
    private final Consumer<TrustValidationReport> onValidated;
    private final JComboBox<TrustStoreService.Kind> sourceCombo = new JComboBox<>(TrustStoreService.Kind.values());
    private final JBTextField externalPathField = new JBTextField();
    private final JBPasswordField passwordField = new JBPasswordField();
    private final JBLabel locationLabel = new JBLabel();
    private final JBLabel statusLabel = new JBLabel("Select a trust store and start validation");
    private final JBTable resultsTable = new JBTable();
    private final JTextArea detailsArea = new JTextArea();
    private final JButton validateButton = new JButton("Validate");
    private JPanel externalPanel;
    private TrustValidationReport report;
    private boolean running;

    TrustValidationDialog(Project project, PemDocument document, Consumer<TrustValidationReport> onValidated) {
        super(project);
        this.project = project;
        this.document = document;
        this.onValidated = onValidated;
        setTitle("Certificate Trust Validation");
        setOKButtonText("Close");
        passwordField.setText("changeit");
        init();
        updateSource();
    }

    @Override
    protected JComponent createCenterPanel() {
        JPanel fileSelector = new JPanel(new BorderLayout(6, 0));
        fileSelector.add(externalPathField, BorderLayout.CENTER);
        JButton browseButton = new JButton("Browse…");
        browseButton.addActionListener(event -> chooseExternalFile());
        fileSelector.add(browseButton, BorderLayout.EAST);
        externalPanel = FormBuilder.createFormBuilder()
                .addLabeledComponent("cacerts / PEM", fileSelector)
                .addLabeledComponent("Password", passwordField)
                .getPanel();

        sourceCombo.addActionListener(event -> updateSource());
        validateButton.addActionListener(event -> startValidation());
        JPanel validatePanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        validatePanel.add(validateButton);

        JPanel configuration = FormBuilder.createFormBuilder()
                .addLabeledComponent("Trust source", sourceCombo)
                .addComponent(externalPanel)
                .addLabeledComponent("Location", locationLabel)
                .addComponent(validatePanel)
                .getPanel();

        resultsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        resultsTable.setRowHeight(24);
        resultsTable.getEmptyText().setText("Trust has not been evaluated");
        resultsTable.getSelectionModel().addListSelectionListener(event -> showResultDetails());
        setResults(List.of());

        detailsArea.setEditable(false);
        detailsArea.setLineWrap(true);
        detailsArea.setWrapStyleWord(true);
        detailsArea.setBorder(JBUI.Borders.empty(8));
        detailsArea.setText("PKIX checks the certification path, signatures, validity periods and CA constraints. "
                + "Revocation (OCSP/CRL), hostname and intended usage are not checked.");

        JSplitPane resultsSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JBScrollPane(resultsTable), new JBScrollPane(detailsArea));
        resultsSplit.setResizeWeight(0.68);
        resultsSplit.setContinuousLayout(true);
        resultsSplit.setBorder(null);
        resultsSplit.setPreferredSize(new Dimension(960, 410));

        JPanel center = new JPanel(new BorderLayout(0, 10));
        center.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        center.add(configuration, BorderLayout.NORTH);
        center.add(resultsSplit, BorderLayout.CENTER);
        center.add(statusLabel, BorderLayout.SOUTH);
        return center;
    }

    @Override
    protected javax.swing.Action[] createActions() {
        return new javax.swing.Action[]{getOKAction()};
    }

    private void chooseExternalFile() {
        FileChooserDescriptor descriptor = FileChooserDescriptorFactory.createSingleFileDescriptor()
                .withTitle("Select cacerts or PEM Trust Store")
                .withDescription("JKS, PKCS#12 and PEM certificate bundles are supported");
        FileChooser.chooseFile(descriptor, project, null, file -> externalPathField.setText(file.getPath()));
    }

    private void updateSource() {
        TrustStoreService.Kind kind = selectedKind();
        externalPanel.setVisible(kind == TrustStoreService.Kind.EXTERNAL_FILE);
        String location = switch (kind) {
            case IDE_RUNTIME -> TrustStoreService.ideRuntimeCacertsPath().toString();
            case OPERATING_SYSTEM -> TrustStoreService.operatingSystemLocation();
            case EXTERNAL_FILE -> externalPathField.getText().isBlank()
                    ? "Select a JKS, PKCS#12 or PEM file"
                    : Path.of(externalPathField.getText()).toAbsolutePath().normalize().toString();
        };
        locationLabel.setText("<html>" + escapeHtml(location) + "</html>");
        locationLabel.setToolTipText(location);
        configurationResize();
    }

    private void configurationResize() {
        externalPanel.getParent().revalidate();
        externalPanel.getParent().repaint();
    }

    TrustStoreService.Kind selectedKind() {
        Object selected = sourceCombo.getSelectedItem();
        return selected instanceof TrustStoreService.Kind kind ? kind : TrustStoreService.Kind.IDE_RUNTIME;
    }

    private void startValidation() {
        if (running) {
            return;
        }
        if (document.getCertificates().isEmpty()) {
            showError("The PEM document contains no certificates to validate");
            return;
        }
        TrustStoreService.Kind kind = selectedKind();
        Path externalPath = null;
        char[] password = null;
        if (kind == TrustStoreService.Kind.EXTERNAL_FILE) {
            if (externalPathField.getText().isBlank()) {
                showError("Select an external cacerts or PEM file");
                return;
            }
            externalPath = Path.of(externalPathField.getText());
            password = passwordField.getPassword();
        }

        running = true;
        validateButton.setEnabled(false);
        statusLabel.setForeground(UIUtil.getLabelForeground());
        statusLabel.setText("Loading trust anchors and validating PKIX paths…");
        Path requestedPath = externalPath;
        char[] requestedPassword = password;
        new Task.Backgroundable(project, "Validating Certificate Trust", false) {
            private TrustValidationReport completedReport;
            private Exception failure;

            @Override
            public void run(@NotNull ProgressIndicator indicator) {
                indicator.setIndeterminate(true);
                try {
                    TrustStoreService.Store store = switch (kind) {
                        case IDE_RUNTIME -> TrustStoreService.loadIdeRuntime();
                        case OPERATING_SYSTEM -> TrustStoreService.loadOperatingSystem();
                        case EXTERNAL_FILE -> TrustStoreService.loadExternal(requestedPath, requestedPassword);
                    };
                    completedReport = TrustValidationService.validate(document, store, Instant.now());
                } catch (Exception exception) {
                    failure = exception;
                } finally {
                    if (requestedPassword != null) {
                        Arrays.fill(requestedPassword, '\0');
                    }
                }
            }

            @Override
            public void onSuccess() {
                running = false;
                validateButton.setEnabled(true);
                if (failure != null) {
                    String message = failure.getMessage() == null ? failure.getClass().getSimpleName() : failure.getMessage();
                    showError(message);
                    return;
                }
                applyReport(completedReport);
            }
        }.queue();
    }

    private void applyReport(TrustValidationReport completedReport) {
        report = completedReport;
        setResults(report.results());
        long trusted = report.results().stream()
                .filter(result -> result.status() == TrustValidationResult.Status.TRUSTED).count();
        statusLabel.setForeground(UIUtil.getLabelForeground());
        statusLabel.setText(trusted + " / " + report.results().size() + " trusted · "
                + report.trustAnchorCount() + " trust anchors · " + report.storeDescription());
        statusLabel.setToolTipText(report.storeLocation());
        onValidated.accept(report);
        if (!report.results().isEmpty()) {
            resultsTable.setRowSelectionInterval(0, 0);
        }
    }

    private void setResults(List<TrustValidationResult> results) {
        DefaultTableModel model = new DefaultTableModel(new String[]{"Certificate", "Trust result", "Summary"}, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        for (TrustValidationResult result : results) {
            String name = CertificateInfo.displayName(
                    document.getCertificates().get(result.certificateIndex()).getCertificate());
            model.addRow(new String[]{name, result.status().getDisplayName(), result.summary()});
        }
        resultsTable.setModel(model);
        resultsTable.getColumnModel().getColumn(0).setPreferredWidth(240);
        resultsTable.getColumnModel().getColumn(1).setPreferredWidth(110);
        resultsTable.getColumnModel().getColumn(2).setPreferredWidth(500);
    }

    private void showResultDetails() {
        int row = resultsTable.getSelectedRow();
        if (report == null || row < 0 || row >= report.results().size()) {
            return;
        }
        TrustValidationResult result = report.results().get(row);
        StringBuilder text = new StringBuilder();
        text.append(result.status().getDisplayName()).append(": ").append(result.summary()).append("\n\n")
                .append(result.details());
        if (!result.path().isEmpty()) {
            text.append("\n\nTrusted path:\n").append(result.pathText());
        }
        text.append("\n\nTrust store:\n").append(report.storeDescription())
                .append("\n").append(report.storeLocation())
                .append("\n\nChecked at: ").append(report.checkedAt());
        detailsArea.setText(text.toString());
        detailsArea.setCaretPosition(0);
    }

    private void showError(String message) {
        statusLabel.setForeground(JBColor.RED);
        statusLabel.setText(message);
        statusLabel.setToolTipText(message);
    }

    private static String escapeHtml(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
