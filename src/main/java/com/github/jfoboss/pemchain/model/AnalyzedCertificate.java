package com.github.jfoboss.pemchain.model;

import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class AnalyzedCertificate {
    public enum SignatureStatus {
        VALID,
        INVALID,
        NOT_VERIFIED
    }

    private final int index;
    private final X509Certificate certificate;
    private final List<Integer> children = new ArrayList<>();
    private final List<String> issues = new ArrayList<>();
    private int parentIndex = -1;
    private int issuerIndex = -1;
    private boolean selfSigned;
    private boolean missingIssuer;
    private SignatureStatus signatureStatus = SignatureStatus.NOT_VERIFIED;

    AnalyzedCertificate(int index, X509Certificate certificate) {
        this.index = index;
        this.certificate = certificate;
    }

    public int getIndex() {
        return index;
    }

    public X509Certificate getCertificate() {
        return certificate;
    }

    public int getParentIndex() {
        return parentIndex;
    }

    void setParentIndex(int parentIndex) {
        this.parentIndex = parentIndex;
    }

    public int getIssuerIndex() {
        return issuerIndex;
    }

    void setIssuerIndex(int issuerIndex) {
        this.issuerIndex = issuerIndex;
    }

    public boolean isSelfSigned() {
        return selfSigned;
    }

    void setSelfSigned(boolean selfSigned) {
        this.selfSigned = selfSigned;
    }

    public boolean isMissingIssuer() {
        return missingIssuer;
    }

    void setMissingIssuer(boolean missingIssuer) {
        this.missingIssuer = missingIssuer;
    }

    public SignatureStatus getSignatureStatus() {
        return signatureStatus;
    }

    void setSignatureStatus(SignatureStatus signatureStatus) {
        this.signatureStatus = signatureStatus;
    }

    public List<Integer> getChildren() {
        return Collections.unmodifiableList(children);
    }

    void addChild(int childIndex) {
        children.add(childIndex);
    }

    void clearChildren() {
        children.clear();
    }

    public List<String> getIssues() {
        return Collections.unmodifiableList(issues);
    }

    void addIssue(String issue) {
        if (!issues.contains(issue)) {
            issues.add(issue);
        }
    }
}
