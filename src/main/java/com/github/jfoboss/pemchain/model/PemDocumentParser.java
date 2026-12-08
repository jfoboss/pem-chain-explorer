package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;

import java.io.IOException;
import java.io.StringReader;
import java.security.PrivateKey;
import java.security.interfaces.DSAKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.util.ArrayList;
import java.util.List;

public final class PemDocumentParser {

    public PemDocument parse(String text) throws IOException {
        List<CertificateEntry> certificates = new ArrayList<>();
        List<KeyEntry> keys = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        try (PEMParser parser = new PEMParser(new StringReader(text))) {
            Object object;
            while ((object = parser.readObject()) != null) {
                if (object instanceof X509CertificateHolder holder) {
                    try {
                        certificates.add(new CertificateEntry(
                                certificates.size(),
                                new JcaX509CertificateConverter().getCertificate(holder)
                        ));
                    } catch (java.security.cert.CertificateException exception) {
                        throw new IOException("Unable to decode X.509 certificate", exception);
                    }
                } else if (object instanceof PrivateKeyInfo privateKeyInfo) {
                    keys.add(inspectPrivateKey(keys.size(), "PKCS#8", privateKeyInfo, warnings));
                } else if (object instanceof PEMKeyPair pair) {
                    keys.add(inspectPrivateKey(keys.size(), "Traditional OpenSSL", pair.getPrivateKeyInfo(), warnings));
                } else if (object instanceof PKCS8EncryptedPrivateKeyInfo) {
                    keys.add(new KeyEntry(keys.size(), "PKCS#8", "Encrypted", -1, true));
                } else if (object instanceof PEMEncryptedKeyPair) {
                    keys.add(new KeyEntry(keys.size(), "Traditional OpenSSL", "Encrypted", -1, true));
                } else {
                    warnings.add("Unsupported PEM object ignored: " + object.getClass().getSimpleName());
                }
            }
        } catch (IOException exception) {
            if (certificates.isEmpty() && keys.isEmpty()) {
                throw exception;
            }
            warnings.add("PEM parsing stopped: " + usefulMessage(exception));
        }
        return new PemDocument(certificates, keys, warnings);
    }

    private static KeyEntry inspectPrivateKey(
            int index,
            String format,
            PrivateKeyInfo privateKeyInfo,
            List<String> warnings
    ) {
        String oid = privateKeyInfo.getPrivateKeyAlgorithm().getAlgorithm().getId();
        String algorithm = algorithmName(oid);
        int keySize = -1;
        try {
            PrivateKey privateKey = new JcaPEMKeyConverter().getPrivateKey(privateKeyInfo);
            algorithm = privateKey.getAlgorithm();
            keySize = keySize(privateKey);
        } catch (Exception exception) {
            warnings.add("A private key was recognized, but its parameters could not be decoded (algorithm " + oid + ").");
        }
        return new KeyEntry(index, format, algorithm, keySize, false);
    }

    static int keySize(Object key) {
        if (key instanceof RSAKey rsaKey) {
            return rsaKey.getModulus().bitLength();
        }
        if (key instanceof ECKey ecKey && ecKey.getParams() != null) {
            return ecKey.getParams().getCurve().getField().getFieldSize();
        }
        if (key instanceof DSAKey dsaKey && dsaKey.getParams() != null) {
            return dsaKey.getParams().getP().bitLength();
        }
        return -1;
    }

    private static String algorithmName(String oid) {
        return switch (oid) {
            case "1.2.840.113549.1.1.1" -> "RSA";
            case "1.2.840.10045.2.1" -> "EC";
            case "1.2.840.10040.4.1" -> "DSA";
            case "1.3.101.112" -> "Ed25519";
            case "1.3.101.113" -> "Ed448";
            case "1.2.840.113549.1.3.1" -> "DH";
            default -> "OID " + oid;
        };
    }

    private static String usefulMessage(Exception exception) {
        String message = exception.getMessage();
        return message == null || message.isBlank() ? exception.getClass().getSimpleName() : message;
    }
}
