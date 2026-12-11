package com.github.jfoboss.pemchain.model;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.util.encoders.Hex;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Mutable accumulator shared by the PEM, PKCS#12, key store and CMS readers. */
final class DocumentBuilder {
    private final String format;
    private final List<CertificateEntry> certificates = new ArrayList<>();
    private final Map<String, Integer> certificateByDigest = new HashMap<>();
    private final List<KeyEntry> keys = new ArrayList<>();
    private final List<InfoItem> items = new ArrayList<>();
    private final List<String> warnings = new ArrayList<>();
    private PemDocument.PasswordState passwordState = PemDocument.PasswordState.NOT_NEEDED;
    private boolean detachedSignature;
    private byte[] embeddedContent;

    DocumentBuilder(String format) {
        this.format = format;
    }

    /** Adds a certificate, keeping every occurrence (PEM bundles are shown exactly as written). */
    int addCertificate(X509Certificate certificate, String source) {
        int index = certificates.size();
        certificates.add(new CertificateEntry(index, certificate, source));
        certificateByDigest.putIfAbsent(digest(certificate), index);
        return index;
    }

    /**
     * Adds a certificate unless the same encoding is already present; the sources are merged.
     * Containers often repeat a certificate (a key entry chain and a trusted entry, several signers).
     */
    int addCertificateOnce(X509Certificate certificate, String source) {
        String digest = digest(certificate);
        Integer existing = certificateByDigest.get(digest);
        if (existing == null) {
            return addCertificate(certificate, source);
        }
        CertificateEntry entry = certificates.get(existing);
        String merged = entry.getSource() == null ? source
                : source == null || entry.getSource().contains(source) ? entry.getSource()
                : entry.getSource() + "; " + source;
        certificates.set(existing, new CertificateEntry(existing, certificate, merged));
        return existing;
    }

    int addCertificateOnce(X509CertificateHolder holder, String source) throws IOException {
        return addCertificateOnce(toCertificate(holder), source);
    }

    /** Index of a certificate with exactly this encoding, or -1. */
    int indexOf(X509Certificate certificate) {
        Integer index = certificateByDigest.get(digest(certificate));
        return index == null ? -1 : index;
    }

    List<CertificateEntry> certificates() {
        return certificates;
    }

    int nextKeyIndex() {
        return keys.size();
    }

    void addKey(KeyEntry key) {
        keys.add(key);
    }

    void addItem(InfoItem item) {
        items.add(item);
    }

    void addItem(int position, InfoItem item) {
        items.add(position, item);
    }

    int itemCount() {
        return items.size();
    }

    void warn(String warning) {
        if (!warnings.contains(warning)) {
            warnings.add(warning);
        }
    }

    boolean isEmpty() {
        return certificates.isEmpty() && keys.isEmpty() && items.isEmpty();
    }

    /** Keeps the most significant state: rejected beats required beats optional beats accepted. */
    void passwordState(PemDocument.PasswordState state) {
        if (rank(state) > rank(passwordState)) {
            passwordState = state;
        }
    }

    void detachedSignature(boolean detached) {
        detachedSignature |= detached;
    }

    /** Remembers the first embedded signed content so that it can be extracted. */
    void embeddedContent(byte[] content) {
        if (embeddedContent == null) {
            embeddedContent = content;
        }
    }

    PemDocument build() {
        return new PemDocument(format, certificates, keys, items, warnings, passwordState, detachedSignature,
                embeddedContent);
    }

    static X509Certificate toCertificate(X509CertificateHolder holder) throws IOException {
        try {
            return new JcaX509CertificateConverter()
                    .setProvider(CryptoProviders.bouncyCastle())
                    .getCertificate(holder);
        } catch (CertificateException exception) {
            throw new IOException("Unable to decode X.509 certificate", exception);
        }
    }

    private static int rank(PemDocument.PasswordState state) {
        return switch (state) {
            case NOT_NEEDED -> 0;
            case ACCEPTED -> 1;
            case OPTIONAL -> 2;
            case REQUIRED -> 3;
            case REJECTED -> 4;
        };
    }

    private static String digest(X509Certificate certificate) {
        try {
            return Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
        } catch (Exception exception) {
            return "identity:" + System.identityHashCode(certificate);
        }
    }
}
