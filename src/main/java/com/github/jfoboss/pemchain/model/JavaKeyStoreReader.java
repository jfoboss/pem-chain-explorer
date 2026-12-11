package com.github.jfoboss.pemchain.model;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.Key;
import java.security.KeyStore;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;

/**
 * Reads Java KeyStore (JKS) and JCEKS files with the JDK provider. Their certificates are stored in
 * clear, so the store is listed without a password; a password adds the integrity check and lets
 * private key parameters be decoded. The well-known default {@code changeit} is tried silently.
 */
final class JavaKeyStoreReader {
    private static final char[] DEFAULT_PASSWORD = "changeit".toCharArray();
    private static final DateTimeFormatter DATE = DateTimeFormatter.ISO_LOCAL_DATE.withZone(ZoneOffset.UTC);

    PemDocument read(byte[] bytes, String type, LoadOptions options) throws IOException {
        DocumentBuilder builder = new DocumentBuilder(type);
        List<CertificateInfo.Row> rows = new ArrayList<>();
        rows.add(new CertificateInfo.Row("Format", type.equals("JCEKS") ? "Java JCEKS key store" : "Java KeyStore (JKS)"));

        char[] password = options.password();
        String integrity;
        KeyStore store;
        if (password != null) {
            try {
                store = load(bytes, type, password);
                integrity = "verified with the supplied password";
                builder.passwordState(PemDocument.PasswordState.ACCEPTED);
            } catch (IOException exception) {
                if (!(exception.getCause() instanceof UnrecoverableKeyException)) {
                    throw exception;
                }
                store = load(bytes, type, null);
                password = null;
                integrity = "FAILED: the password does not match";
                builder.passwordState(PemDocument.PasswordState.REJECTED);
            }
        } else {
            KeyStore withDefault = tryLoad(bytes, type, DEFAULT_PASSWORD);
            if (withDefault != null) {
                store = withDefault;
                password = DEFAULT_PASSWORD;
                integrity = "verified with the default password 'changeit'";
                builder.passwordState(PemDocument.PasswordState.ACCEPTED);
            } else {
                store = load(bytes, type, null);
                integrity = "not checked (enter the store password to verify)";
                builder.passwordState(PemDocument.PasswordState.OPTIONAL);
            }
        }
        rows.add(new CertificateInfo.Row("Integrity", integrity));

        int keyEntries = 0;
        int trustedEntries = 0;
        int secretEntries = 0;
        List<String> aliases;
        try {
            aliases = Collections.list(store.aliases());
        } catch (Exception exception) {
            throw new IOException("Unable to list key store entries: " + PemDocumentParser.usefulMessage(exception), exception);
        }
        Collections.sort(aliases);
        for (String alias : aliases) {
            try {
                String createdDate = createdDate(store, alias);
                String created = createdDate == null ? "" : " (created " + createdDate + ")";
                if (store.isCertificateEntry(alias)) {
                    trustedEntries++;
                    Certificate certificate = store.getCertificate(alias);
                    if (certificate instanceof X509Certificate x509) {
                        builder.addCertificateOnce(x509, "trusted certificate entry '" + alias + "'" + created);
                    }
                } else if (store.isKeyEntry(alias)) {
                    Certificate[] chain = store.getCertificateChain(alias);
                    if (chain == null || chain.length == 0) {
                        secretEntries++;
                        readSecretKey(builder, store, alias, password);
                        continue;
                    }
                    keyEntries++;
                    for (int position = 0; position < chain.length; position++) {
                        if (chain[position] instanceof X509Certificate x509) {
                            builder.addCertificateOnce(x509, "key entry '" + alias + "'"
                                    + (position == 0 ? "" : " chain #" + position) + created);
                        }
                    }
                    readPrivateKey(builder, store, alias, password, chain[0], createdDate);
                }
            } catch (Exception exception) {
                builder.warn("Key store entry '" + alias + "' could not be read: "
                        + PemDocumentParser.usefulMessage(exception));
            }
        }
        rows.add(new CertificateInfo.Row("Entries", String.valueOf(aliases.size())));
        rows.add(new CertificateInfo.Row("Private key entries", String.valueOf(keyEntries)));
        rows.add(new CertificateInfo.Row("Trusted certificate entries", String.valueOf(trustedEntries)));
        if (secretEntries > 0) {
            rows.add(new CertificateInfo.Row("Secret key entries", String.valueOf(secretEntries)));
        }
        String subtitle = aliases.size() + (aliases.size() == 1 ? " entry" : " entries")
                + " · integrity " + (integrity.startsWith("verified") ? "verified"
                : integrity.startsWith("FAILED") ? "check failed" : "not checked");
        builder.addItem(0, new InfoItem(InfoItem.Kind.CONTAINER, type + " key store", subtitle,
                integrity.startsWith("FAILED") ? InfoItem.Status.ERROR
                        : integrity.startsWith("verified") ? InfoItem.Status.OK : InfoItem.Status.NEUTRAL,
                rows, -1, null));
        return builder.build();
    }

    private static void readPrivateKey(
            DocumentBuilder builder,
            KeyStore store,
            String alias,
            char[] password,
            Certificate leaf,
            String createdDate
    ) {
        List<CertificateInfo.Row> attributes = new ArrayList<>();
        attributes.add(new CertificateInfo.Row("Alias", alias));
        if (createdDate != null) {
            attributes.add(new CertificateInfo.Row("Created", createdDate));
        }
        if (leaf instanceof X509Certificate x509) {
            attributes.add(new CertificateInfo.Row("Paired certificate", CertificateInfo.displayName(x509)));
        }
        String algorithm = leaf.getPublicKey() == null ? "unknown" : PemDocumentParser.publicKeyAlgorithm(leaf.getPublicKey());
        int keySize = leaf.getPublicKey() == null ? -1 : PemDocumentParser.keySize(leaf.getPublicKey());
        boolean encrypted = true;
        if (password != null) {
            try {
                Key key = store.getKey(alias, password);
                if (key != null) {
                    encrypted = false;
                    attributes.add(new CertificateInfo.Row("Key password", "same as store password"));
                }
            } catch (UnrecoverableKeyException exception) {
                attributes.add(new CertificateInfo.Row("Key password", "differs from the store password"));
            } catch (Exception exception) {
                attributes.add(new CertificateInfo.Row("Key password", "not checked: "
                        + PemDocumentParser.usefulMessage(exception)));
            }
        }
        attributes.add(new CertificateInfo.Row("Algorithm source", "public key of the paired certificate"));
        builder.addKey(new KeyEntry(builder.nextKeyIndex(), "Key store entry", algorithm, keySize, encrypted,
                alias, attributes));
    }

    private static void readSecretKey(
            DocumentBuilder builder,
            KeyStore store,
            String alias,
            char[] password
    ) {
        List<CertificateInfo.Row> attributes = new ArrayList<>();
        attributes.add(new CertificateInfo.Row("Alias", alias));
        attributes.add(new CertificateInfo.Row("Entry type", "secret key"));
        String algorithm = "Secret key";
        int size = -1;
        boolean encrypted = true;
        if (password != null) {
            try {
                Key key = store.getKey(alias, password);
                if (key != null) {
                    algorithm = key.getAlgorithm();
                    size = key.getEncoded() == null ? -1 : key.getEncoded().length * 8;
                    encrypted = false;
                }
            } catch (Exception ignored) {
                // Shown as an encrypted entry.
            }
        }
        builder.addKey(new KeyEntry(builder.nextKeyIndex(), "Key store secret key", algorithm, size, encrypted,
                alias, attributes));
    }

    private static String createdDate(KeyStore store, String alias) {
        try {
            Date date = store.getCreationDate(alias);
            return date == null ? null : DATE.format(date.toInstant());
        } catch (Exception exception) {
            return null;
        }
    }

    private static KeyStore tryLoad(byte[] bytes, String type, char[] password) {
        try {
            return load(bytes, type, password);
        } catch (IOException exception) {
            return null;
        }
    }

    private static KeyStore load(byte[] bytes, String type, char[] password) throws IOException {
        try {
            KeyStore store = KeyStore.getInstance(type);
            store.load(new ByteArrayInputStream(bytes), password);
            return store;
        } catch (IOException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IOException("Unable to load " + type + " key store: "
                    + PemDocumentParser.usefulMessage(exception), exception);
        }
    }
}
