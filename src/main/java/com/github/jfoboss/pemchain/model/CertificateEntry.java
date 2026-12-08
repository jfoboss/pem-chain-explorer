package com.github.jfoboss.pemchain.model;

import java.security.cert.X509Certificate;

public final class CertificateEntry {
    private final int index;
    private final X509Certificate certificate;

    public CertificateEntry(int index, X509Certificate certificate) {
        this.index = index;
        this.certificate = certificate;
    }

    public int getIndex() {
        return index;
    }

    public X509Certificate getCertificate() {
        return certificate;
    }
}
