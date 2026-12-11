package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1SequenceParser;
import org.bouncycastle.asn1.ASN1StreamParser;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.util.encoders.Base64;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.List;

/**
 * Entry point for every supported file: detects the format from the content (not the extension)
 * and dispatches to the PEM, PKCS#12, Java KeyStore or CMS reader.
 */
public final class CryptoDocumentLoader {
    public enum Format {
        PEM("PEM"),
        PKCS12("PKCS#12"),
        JKS("JKS"),
        JCEKS("JCEKS"),
        CMS("CMS / PKCS#7"),
        X509_DER("DER certificate"),
        UNKNOWN("unknown");

        private final String displayName;

        Format(String displayName) {
            this.displayName = displayName;
        }

        public String getDisplayName() {
            return displayName;
        }
    }

    /** PEM labels the explorer understands; other armored text (PGP, SSH) is not claimed. */
    private static final List<String> PEM_HEADERS = List.of(
            "-----BEGIN CERTIFICATE-----",
            "-----BEGIN TRUSTED CERTIFICATE-----",
            "-----BEGIN X509 CERTIFICATE-----",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN DSA PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN PKCS7-----",
            "-----BEGIN CMS-----"
    );

    private static final String SIGNED_DATA = "1.2.840.113549.1.7.2";
    private static final String ENVELOPED_DATA = "1.2.840.113549.1.7.3";
    private static final int MAX_BASE64_SNIFF = 64 * 1024 * 1024;

    public PemDocument load(byte[] bytes) throws IOException {
        return load(bytes, LoadOptions.NONE);
    }

    public PemDocument load(byte[] bytes, LoadOptions options) throws IOException {
        Format format = detectBinary(bytes);
        if (format != Format.UNKNOWN) {
            return loadBinary(bytes, format, options);
        }
        String text = new String(bytes, StandardCharsets.UTF_8);
        if (containsPemHeader(text)) {
            return new PemDocumentParser().parse(text, options);
        }
        byte[] decoded = decodeBareBase64(text);
        if (decoded != null) {
            Format decodedFormat = detectBinary(decoded);
            if (decodedFormat != Format.UNKNOWN) {
                return loadBinary(decoded, decodedFormat, options);
            }
        }
        throw new IOException("Unrecognized file: expected PEM, DER certificate, PKCS#12, JKS/JCEKS or CMS/PKCS#7");
    }

    /** Cheap content check suitable for editor/action availability; does not decode the whole file. */
    public static Format detect(byte[] bytes) {
        Format binary = detectBinary(bytes);
        if (binary != Format.UNKNOWN) {
            return binary;
        }
        String text = new String(bytes, StandardCharsets.UTF_8);
        if (containsPemHeader(text)) {
            return Format.PEM;
        }
        byte[] decoded = decodeBareBase64(text);
        return decoded == null ? Format.UNKNOWN : detectBinary(decoded);
    }

    public static boolean containsPemHeader(String text) {
        for (String header : PEM_HEADERS) {
            if (text.contains(header)) {
                return true;
            }
        }
        return false;
    }

    private PemDocument loadBinary(byte[] der, Format format, LoadOptions options) throws IOException {
        return switch (format) {
            case PKCS12 -> new Pkcs12Reader().read(der, options);
            case JKS -> new JavaKeyStoreReader().read(der, "JKS", options);
            case JCEKS -> new JavaKeyStoreReader().read(der, "JCEKS", options);
            case CMS -> {
                ContentInfo contentInfo;
                try {
                    contentInfo = ContentInfo.getInstance(ASN1Primitive.fromByteArray(der));
                } catch (RuntimeException exception) {
                    throw new IOException("Invalid CMS structure: " + PemDocumentParser.usefulMessage(exception), exception);
                }
                DocumentBuilder builder = new DocumentBuilder("CMS / PKCS#7");
                new CmsReader().read(contentInfo, builder, options);
                yield builder.build();
            }
            case X509_DER -> {
                DocumentBuilder builder = new DocumentBuilder("DER");
                builder.addCertificate(derCertificate(der), null);
                yield builder.build();
            }
            default -> throw new IOException("Unsupported format " + format.getDisplayName());
        };
    }

    private static X509Certificate derCertificate(byte[] der) throws IOException {
        try {
            return (X509Certificate) CertificateFactory.getInstance("X.509", CryptoProviders.bouncyCastle())
                    .generateCertificate(new ByteArrayInputStream(der));
        } catch (Exception exception) {
            throw new IOException("DER data is not an X.509 certificate (a CRL or another structure?): "
                    + PemDocumentParser.usefulMessage(exception), exception);
        }
    }

    static Format detectBinary(byte[] bytes) {
        if (bytes.length >= 4) {
            int magic = ((bytes[0] & 0xFF) << 24) | ((bytes[1] & 0xFF) << 16) | ((bytes[2] & 0xFF) << 8) | (bytes[3] & 0xFF);
            if (magic == 0xFEEDFEED) {
                return Format.JKS;
            }
            if (magic == 0xCECECECE) {
                return Format.JCEKS;
            }
        }
        if (bytes.length < 8 || bytes[0] != 0x30) {
            return Format.UNKNOWN;
        }
        try {
            ASN1Encodable outer = new ASN1StreamParser(bytes).readObject();
            if (!(outer instanceof ASN1SequenceParser sequence)) {
                return Format.UNKNOWN;
            }
            ASN1Encodable first = sequence.readObject();
            if (first instanceof ASN1Integer version) {
                ASN1Encodable second = sequence.readObject();
                return version.hasValue(3) && second instanceof ASN1SequenceParser ? Format.PKCS12 : Format.UNKNOWN;
            }
            if (first instanceof ASN1ObjectIdentifier type) {
                return type.getId().equals(SIGNED_DATA) || type.getId().equals(ENVELOPED_DATA)
                        || type.getId().startsWith("1.2.840.113549.1.7.") ? Format.CMS : Format.UNKNOWN;
            }
            if (first instanceof ASN1SequenceParser) {
                // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE, signatureAlgorithm, signature }
                return Format.X509_DER;
            }
        } catch (Exception ignored) {
            // Not DER/BER.
        }
        return Format.UNKNOWN;
    }

    /** Decodes Base64 without PEM armor (as written by some signing tools), or returns null. */
    private static byte[] decodeBareBase64(String text) {
        String compact = text.strip();
        if (compact.startsWith("﻿")) {
            compact = compact.substring(1);
        }
        if (compact.length() < 16 || compact.length() > MAX_BASE64_SNIFF) {
            return null;
        }
        StringBuilder clean = new StringBuilder(compact.length());
        for (int index = 0; index < compact.length(); index++) {
            char character = compact.charAt(index);
            if (Character.isWhitespace(character)) {
                continue;
            }
            boolean base64 = (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z')
                    || (character >= '0' && character <= '9') || character == '+' || character == '/' || character == '=';
            if (!base64) {
                return null;
            }
            clean.append(character);
        }
        if (!clean.toString().startsWith("M")) {
            // DER SEQUENCE (0x30) always encodes to a leading 'M'.
            return null;
        }
        try {
            return Base64.decode(clean.toString());
        } catch (RuntimeException exception) {
            return null;
        }
    }
}
