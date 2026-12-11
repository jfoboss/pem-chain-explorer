package com.github.jfoboss.pemchain.ui;

import com.github.jfoboss.pemchain.model.AnalyzedCertificate;
import com.github.jfoboss.pemchain.model.CertificateInfo;
import com.github.jfoboss.pemchain.model.ChainAnalysis;
import com.github.jfoboss.pemchain.model.InfoItem;
import com.github.jfoboss.pemchain.model.PemDocument;
import com.github.jfoboss.pemchain.model.TrustValidationReport;
import com.github.jfoboss.pemchain.model.TrustValidationResult;
import com.intellij.icons.AllIcons;
import com.intellij.ui.ColoredTreeCellRenderer;
import com.intellij.ui.JBColor;
import com.intellij.ui.SimpleTextAttributes;
import org.jetbrains.annotations.NotNull;

import javax.swing.JTree;
import java.awt.Color;
import java.time.Instant;

final class PemTreeCellRenderer extends ColoredTreeCellRenderer {
    private static final SimpleTextAttributes VALID = new SimpleTextAttributes(
            SimpleTextAttributes.STYLE_PLAIN, new JBColor(new Color(0x2E7D32), new Color(0x73BD79)));
    private static final SimpleTextAttributes WARNING = new SimpleTextAttributes(
            SimpleTextAttributes.STYLE_PLAIN, new JBColor(new Color(0x9A6700), new Color(0xD9A43B)));

    private final ChainAnalysis analysis;
    private final PemDocument document;
    private final Instant now;
    private final TrustValidationReport trustReport;

    PemTreeCellRenderer(ChainAnalysis analysis, PemDocument document, Instant now, TrustValidationReport trustReport) {
        this.analysis = analysis;
        this.document = document;
        this.now = now;
        this.trustReport = trustReport;
    }

    @Override
    public void customizeCellRenderer(
            @NotNull JTree tree,
            Object value,
            boolean selected,
            boolean expanded,
            boolean leaf,
            int row,
            boolean hasFocus
    ) {
        Object userObject = value instanceof javax.swing.tree.DefaultMutableTreeNode node ? node.getUserObject() : null;
        if (!(userObject instanceof PemNode node)) {
            return;
        }
        switch (node.getKind()) {
            case CERTIFICATE -> renderCertificate(node.getCertificateIndex());
            case KEY -> {
                setIcon(AllIcons.Nodes.Field);
                append("Private key");
                append("  " + node.getKeyEntry().describe(), SimpleTextAttributes.GRAYED_ATTRIBUTES);
            }
            case ITEM -> renderItem(node.getItem());
            case ISSUE -> {
                setIcon(AllIcons.General.Error);
                append(node.getText(), SimpleTextAttributes.ERROR_ATTRIBUTES);
            }
            case WARNING -> {
                setIcon(AllIcons.General.Warning);
                append(node.getText(), WARNING);
            }
            case INFO -> {
                setIcon(AllIcons.General.Information);
                append(node.getText(), SimpleTextAttributes.GRAYED_ATTRIBUTES);
            }
        }
    }

    private void renderItem(InfoItem item) {
        setIcon(switch (item.status()) {
            case OK -> item.kind() == InfoItem.Kind.CONTAINER ? AllIcons.Nodes.Folder : AllIcons.General.InspectionsOK;
            case WARNING -> AllIcons.General.Warning;
            case ERROR -> AllIcons.General.Error;
            case NEUTRAL -> item.kind() == InfoItem.Kind.CONTAINER ? AllIcons.Nodes.Folder : AllIcons.General.Information;
        });
        append(item.title(), item.kind() == InfoItem.Kind.CONTAINER
                ? SimpleTextAttributes.REGULAR_BOLD_ATTRIBUTES : SimpleTextAttributes.REGULAR_ATTRIBUTES);
        if (item.subtitle() != null && !item.subtitle().isEmpty()) {
            append("  " + item.subtitle(), switch (item.status()) {
                case OK -> VALID;
                case WARNING -> WARNING;
                case ERROR -> SimpleTextAttributes.ERROR_ATTRIBUTES;
                case NEUTRAL -> SimpleTextAttributes.GRAYED_ATTRIBUTES;
            });
        }
    }

    private void renderCertificate(int index) {
        AnalyzedCertificate entry = analysis.getCertificates().get(index);
        setIcon(AllIcons.Nodes.Class);
        append(CertificateInfo.displayName(entry.getCertificate()));
        String source = index < document.getCertificates().size() ? document.getCertificates().get(index).getSource() : null;
        if (source != null && !source.equals("CMS certificate set") && !source.equals("PKCS#12 certificate bag")) {
            append("  [" + source + "]", SimpleTextAttributes.GRAYED_ATTRIBUTES);
        }
        CertificateInfo.TemporalStatus temporal = CertificateInfo.temporalStatus(entry.getCertificate(), now);
        SimpleTextAttributes validityAttributes = switch (temporal) {
            case VALID -> VALID;
            case EXPIRED -> SimpleTextAttributes.ERROR_ATTRIBUTES;
            case NOT_YET_VALID -> WARNING;
        };
        append("  " + CertificateInfo.validityLine(entry.getCertificate(), now), validityAttributes);
        switch (entry.getSignatureStatus()) {
            case VALID -> append("  Signature valid", SimpleTextAttributes.GRAYED_ATTRIBUTES);
            case INVALID -> append("  Signature invalid", SimpleTextAttributes.ERROR_ATTRIBUTES);
            case NOT_VERIFIED -> append("  Signature not verified", WARNING);
        }
        TrustValidationResult trustResult = trustReport == null ? null : trustReport.forCertificate(index);
        if (trustResult != null) {
            SimpleTextAttributes trustAttributes = switch (trustResult.status()) {
                case TRUSTED -> VALID;
                case NOT_TRUSTED -> SimpleTextAttributes.ERROR_ATTRIBUTES;
                case ERROR -> WARNING;
            };
            append("  " + trustResult.status().getDisplayName(), trustAttributes);
        }
    }
}
