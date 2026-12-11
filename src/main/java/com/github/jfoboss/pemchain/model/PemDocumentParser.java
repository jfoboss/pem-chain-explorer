package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;

import java.io.IOException;
import java.io.StringReader;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.DSAKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;

public final class PemDocumentParser {

    public PemDocument parse(String text) throws IOException {
        return parse(text, LoadOptions.NONE);
    }

    public PemDocument parse(String text, LoadOptions options) throws IOException {
        DocumentBuilder builder = new DocumentBuilder("PEM");
        parseInto(text, builder, options);
        return builder.build();
    }

    void parseInto(String text, DocumentBuilder builder, LoadOptions options) throws IOException {
        try (PEMParser parser = new PEMParser(new StringReader(text))) {
            Object object;
            while ((object = parser.readObject()) != null) {
                if (object instanceof X509CertificateHolder holder) {
                    builder.addCertificate(DocumentBuilder.toCertificate(holder), null);
                } else if (object instanceof PrivateKeyInfo privateKeyInfo) {
                    builder.addKey(inspectPrivateKey(builder.nextKeyIndex(), "PKCS#8", privateKeyInfo, builder));
                } else if (object instanceof PEMKeyPair pair) {
                    builder.addKey(inspectPrivateKey(builder.nextKeyIndex(), "Traditional OpenSSL",
                            pair.getPrivateKeyInfo(), builder));
                } else if (object instanceof PKCS8EncryptedPrivateKeyInfo) {
                    builder.addKey(new KeyEntry(builder.nextKeyIndex(), "PKCS#8", "Encrypted", -1, true));
                } else if (object instanceof PEMEncryptedKeyPair) {
                    builder.addKey(new KeyEntry(builder.nextKeyIndex(), "Traditional OpenSSL", "Encrypted", -1, true));
                } else if (object instanceof ContentInfo contentInfo) {
                    new CmsReader().read(contentInfo, builder, options);
                } else {
                    builder.warn("Unsupported PEM object ignored: " + object.getClass().getSimpleName());
                }
            }
        } catch (IOException exception) {
            if (builder.isEmpty()) {
                throw exception;
            }
            builder.warn("PEM parsing stopped: " + usefulMessage(exception));
        }
    }

    private static KeyEntry inspectPrivateKey(
            int index,
            String format,
            PrivateKeyInfo privateKeyInfo,
            DocumentBuilder builder
    ) {
        KeyDescription description = describePrivateKey(privateKeyInfo, builder);
        return new KeyEntry(index, format, description.algorithm(), description.keySize(), false);
    }

    /** Algorithm and size of a decrypted private key; never exposes the key material. */
    static KeyDescription describePrivateKey(PrivateKeyInfo privateKeyInfo, DocumentBuilder builder) {
        String oid = privateKeyInfo.getPrivateKeyAlgorithm().getAlgorithm().getId();
        String algorithm = algorithmName(oid);
        int keySize = -1;
        try {
            PrivateKey privateKey = new JcaPEMKeyConverter()
                    .setProvider(CryptoProviders.bouncyCastle())
                    .getPrivateKey(privateKeyInfo);
            if (algorithm.startsWith("OID ")) {
                algorithm = privateKey.getAlgorithm();
            }
            keySize = keySize(privateKey);
        } catch (Exception exception) {
            builder.warn("A private key was recognized, but its parameters could not be decoded (algorithm " + oid + ").");
        }
        return new KeyDescription(algorithm, keySize);
    }

    record KeyDescription(String algorithm, int keySize) {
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
        if (key instanceof Key encodedKey) {
            return switch (algorithmOid(encodedKey)) {
                case "1.2.643.2.2.19" -> 256;
                case "1.2.643.7.1.1.1.1" -> 256;
                case "1.2.643.7.1.1.1.2" -> 512;
                default -> -1;
            };
        }
        return -1;
    }

    static String publicKeyAlgorithm(PublicKey publicKey) {
        String algorithm = algorithmName(algorithmOid(publicKey));
        return algorithm.startsWith("OID ") ? publicKey.getAlgorithm() : algorithm;
    }

    private static String algorithmOid(Key key) {
        try {
            if (key instanceof PublicKey) {
                return SubjectPublicKeyInfo.getInstance(key.getEncoded()).getAlgorithm().getAlgorithm().getId();
            }
            return PrivateKeyInfo.getInstance(key.getEncoded()).getPrivateKeyAlgorithm().getAlgorithm().getId();
        } catch (RuntimeException exception) {
            return "";
        }
    }

    static String usefulMessage(Throwable exception) {
        String message = exception.getMessage();
        return message == null || message.isBlank() ? exception.getClass().getSimpleName() : message;
    }

    static String algorithmName(String oid) {
        return switch (oid) {
            case "1.2.840.113549.1.1.1" -> "RSA";
            case "1.2.840.10045.2.1" -> "EC";
            case "1.2.840.10040.4.1" -> "DSA";
            case "1.3.101.112" -> "Ed25519";
            case "1.3.101.113" -> "Ed448";
            case "1.2.840.113549.1.3.1" -> "DH";
            case "1.2.643.2.2.19" -> "GOST R 34.10-2001";
            case "1.2.643.7.1.1.1.1" -> "GOST R 34.10-2012-256";
            case "1.2.643.7.1.1.1.2" -> "GOST R 34.10-2012-512";
            default -> "OID " + oid;
        };
    }

}
