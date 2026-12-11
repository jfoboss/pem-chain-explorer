package com.github.jfoboss.pemchain.model;

import java.security.cert.X509Certificate;

public final class CertificateEntry {
    private final int index;
    private final X509Certificate certificate;
    private final String source;

    public CertificateEntry(int index, X509Certificate certificate) {
        this(index, certificate, null);
    }

    public CertificateEntry(int index, X509Certificate certificate, String source) {
        this.index = index;
        this.certificate = certificate;
        this.source = source;
    }

    public int getIndex() {
        return index;
    }

    public X509Certificate getCertificate() {
        return certificate;
    }

    /** Where the certificate came from inside a container (key store alias, CMS certificate set), or null. */
    public String getSource() {
        return source;
    }
}
