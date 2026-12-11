package com.github.jfoboss.pemchain.model;

import java.util.List;

/**
 * Everything decoded from one file: certificates, private keys, container-level information
 * (PKCS#12 / Java KeyStore / CMS) and non-fatal warnings. The name is historical: the document
 * is no longer limited to PEM input.
 */
public final class PemDocument {
    public enum PasswordState {
        /** The format has no password or everything was readable without one. */
        NOT_NEEDED,
        /** Some content (or the integrity check) needs a password that was not supplied. */
        REQUIRED,
        /** A supplied password did not match. */
        REJECTED,
        /** A password was supplied (or a default one worked) and was accepted. */
        ACCEPTED,
        /** Everything is readable, but a password would allow an integrity check or key details. */
        OPTIONAL
    }

    private final String format;
    private final List<CertificateEntry> certificates;
    private final List<KeyEntry> keys;
    private final List<InfoItem> items;
    private final List<String> warnings;
    private final PasswordState passwordState;
    private final boolean detachedSignature;
    private final byte[] embeddedContent;

    public PemDocument(List<CertificateEntry> certificates, List<KeyEntry> keys, List<String> warnings) {
        this("PEM", certificates, keys, List.of(), warnings, PasswordState.NOT_NEEDED, false, null);
    }

    public PemDocument(
            String format,
            List<CertificateEntry> certificates,
            List<KeyEntry> keys,
            List<InfoItem> items,
            List<String> warnings,
            PasswordState passwordState,
            boolean detachedSignature,
            byte[] embeddedContent
    ) {
        this.format = format;
        this.certificates = List.copyOf(certificates);
        this.keys = List.copyOf(keys);
        this.items = List.copyOf(items);
        this.warnings = List.copyOf(warnings);
        this.passwordState = passwordState;
        this.detachedSignature = detachedSignature;
        this.embeddedContent = embeddedContent;
    }

    /** Human-readable container format, e.g. {@code PEM}, {@code PKCS#12}, {@code JKS}, {@code CMS SignedData}. */
    public String getFormat() {
        return format;
    }

    public List<CertificateEntry> getCertificates() {
        return certificates;
    }

    public List<KeyEntry> getKeys() {
        return keys;
    }

    /** Container summaries, signers and key store entries, in display order. */
    public List<InfoItem> getItems() {
        return items;
    }

    public List<String> getWarnings() {
        return warnings;
    }

    public PasswordState getPasswordState() {
        return passwordState;
    }

    public boolean isPasswordNeeded() {
        return passwordState == PasswordState.REQUIRED || passwordState == PasswordState.REJECTED;
    }

    /** True when entering a password could reveal more: it is needed, or optional for an integrity check. */
    public boolean canUsePassword() {
        return isPasswordNeeded() || passwordState == PasswordState.OPTIONAL;
    }

    /** True for a CMS signature whose signed content is not embedded (a detached .sig/.p7s). */
    public boolean isDetachedSignature() {
        return detachedSignature;
    }

    /** The signed document embedded in an attached CMS signature (.p7m, attached .sig), or null. */
    public byte[] getEmbeddedContent() {
        return embeddedContent;
    }
}
