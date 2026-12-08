package com.github.jfoboss.pemchain.model;

import java.util.List;

public final class PemDocument {
    private final List<CertificateEntry> certificates;
    private final List<KeyEntry> keys;
    private final List<String> warnings;

    public PemDocument(List<CertificateEntry> certificates, List<KeyEntry> keys, List<String> warnings) {
        this.certificates = List.copyOf(certificates);
        this.keys = List.copyOf(keys);
        this.warnings = List.copyOf(warnings);
    }

    public List<CertificateEntry> getCertificates() {
        return certificates;
    }

    public List<KeyEntry> getKeys() {
        return keys;
    }

    public List<String> getWarnings() {
        return warnings;
    }
}
