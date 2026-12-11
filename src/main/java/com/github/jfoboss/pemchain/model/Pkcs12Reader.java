package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.ContentInfo;
import org.bouncycastle.asn1.pkcs.EncryptedData;
import org.bouncycastle.asn1.pkcs.MacData;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.Pfx;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.util.ASN1Dump;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.pkcs.PKCS12PfxPdu;
import org.bouncycastle.pkcs.PKCS12SafeBag;
import org.bouncycastle.pkcs.PKCS12SafeBagFactory;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.jcajce.JcePKCS12MacCalculatorBuilderProvider;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEInputDecryptorProviderBuilder;
import org.bouncycastle.util.encoders.Hex;

import java.io.IOException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads PKCS#12 / PFX files. Certificates stored in plain safe contents are shown even without a
 * password; encrypted safe contents and shrouded keys are decrypted with the supplied password, or
 * with the empty password when none was given (a common export default).
 */
final class Pkcs12Reader {

    private static final char[] JAVA_DEFAULT_PASSWORD = "changeit".toCharArray();

    PemDocument read(byte[] bytes, LoadOptions options) throws IOException {
        if (options.password() != null) {
            return read(bytes, options.password(), "accepted");
        }
        PemDocument empty = read(bytes, new char[0], "empty password (no password)");
        if (!empty.isPasswordNeeded()) {
            return empty;
        }
        // keytool and Java trust stores default to "changeit", also for PKCS#12 files named .jks.
        PemDocument javaDefault = read(bytes, JAVA_DEFAULT_PASSWORD, "Java default password 'changeit'");
        return javaDefault.isPasswordNeeded() ? empty : javaDefault;
    }

    private PemDocument read(byte[] bytes, char[] password, String acceptedText) throws IOException {
        boolean userPassword = acceptedText.equals("accepted");
        Pfx pfx;
        try {
            pfx = Pfx.getInstance(bytes);
        } catch (RuntimeException exception) {
            throw new IOException("Not a valid PKCS#12 structure: " + PemDocumentParser.usefulMessage(exception), exception);
        }
        PKCS12PfxPdu pdu = new PKCS12PfxPdu(pfx);

        DocumentBuilder builder = new DocumentBuilder("PKCS#12");
        List<CertificateInfo.Row> rows = new ArrayList<>();
        rows.add(new CertificateInfo.Row("Format", "PKCS#12 / PFX"));

        Boolean macValid = null;
        if (pdu.hasMac()) {
            MacData macData = pfx.getMacData();
            rows.add(new CertificateInfo.Row("Integrity (MAC)", AlgorithmNames.name(pdu.getMacAlgorithmID())
                    + (macData.getIterationCount() == null ? "" : ", " + macData.getIterationCount() + " iterations")));
            try {
                macValid = pdu.isMacValid(new JcePKCS12MacCalculatorBuilderProvider()
                        .setProvider(CryptoProviders.bouncyCastle()), password);
            } catch (Exception exception) {
                macValid = false;
            }
            if (!macValid && password.length == 0) {
                macValid = EmptyPasswordPkcs12.macMatches(pfx);
            }
        } else {
            rows.add(new CertificateInfo.Row("Integrity (MAC)", "absent"));
        }

        List<InputDecryptorProvider> decryptors = new ArrayList<>();
        try {
            decryptors.add(new JcePKCSPBEInputDecryptorProviderBuilder()
                    .setProvider(CryptoProviders.bouncyCastle())
                    .setTryWrongPKCS12Zero(password.length == 0)
                    .build(password));
        } catch (RuntimeException exception) {
            throw new IOException("Unable to prepare PKCS#12 decryption: " + PemDocumentParser.usefulMessage(exception), exception);
        }
        if (password.length == 0) {
            decryptors.add(EmptyPasswordPkcs12.pbes2Decryptor());
        }

        Set<String> protections = new LinkedHashSet<>();
        List<PendingKey> pendingKeys = new ArrayList<>();
        Map<String, Integer> certificateByKeyId = new HashMap<>();
        int encryptedParts = 0;
        int decryptedParts = 0;
        int certificateBags = 0;

        ContentInfo[] contents;
        try {
            contents = pdu.getContentInfos();
        } catch (RuntimeException exception) {
            throw new IOException("Unable to read PKCS#12 contents: " + PemDocumentParser.usefulMessage(exception), exception);
        }
        for (ContentInfo content : contents) {
            PKCS12SafeBagFactory factory;
            if (PKCSObjectIdentifiers.encryptedData.equals(content.getContentType())) {
                encryptedParts++;
                String protection = AlgorithmNames.passwordBasedEncryption(EncryptedData.getInstance(content.getContent())
                        .getEncryptionAlgorithm());
                protections.add("certificates: " + protection);
                factory = decryptSafeContents(content, decryptors);
                if (factory == null) {
                    continue;
                }
                decryptedParts++;
            } else if (PKCSObjectIdentifiers.data.equals(content.getContentType())) {
                factory = new PKCS12SafeBagFactory(content);
            } else {
                builder.warn("Unsupported PKCS#12 safe contents type ignored: "
                        + AlgorithmNames.nameWithOid(content.getContentType().getId()));
                continue;
            }
            for (PKCS12SafeBag bag : factory.getSafeBags()) {
                String friendlyName = friendlyName(bag);
                String keyId = localKeyId(bag);
                if (bag.getBagValue() instanceof X509CertificateHolder holder) {
                    certificateBags++;
                    X509Certificate certificate = DocumentBuilder.toCertificate(holder);
                    int index = builder.addCertificateOnce(certificate, friendlyName == null
                            ? "PKCS#12 certificate bag" : "PKCS#12 friendly name '" + friendlyName + "'");
                    if (keyId != null) {
                        certificateByKeyId.put(keyId, index);
                    }
                } else if (bag.getBagValue() instanceof PKCS8EncryptedPrivateKeyInfo encrypted) {
                    String protection = AlgorithmNames.passwordBasedEncryption(encrypted.getEncryptionAlgorithm());
                    protections.add("private keys: " + protection);
                    PrivateKeyInfo decrypted = decryptKey(encrypted, decryptors);
                    pendingKeys.add(new PendingKey(friendlyName, keyId, protection, decrypted, decrypted == null));
                } else if (bag.getBagValue() instanceof PrivateKeyInfo plain) {
                    protections.add("private keys: not encrypted");
                    pendingKeys.add(new PendingKey(friendlyName, keyId, "not encrypted", plain, false));
                } else {
                    builder.warn("PKCS#12 bag ignored: " + AlgorithmNames.nameWithOid(bag.getType().getId()));
                }
            }
        }

        for (PendingKey pending : pendingKeys) {
            List<CertificateInfo.Row> attributes = new ArrayList<>();
            if (pending.friendlyName() != null) {
                attributes.add(new CertificateInfo.Row("Friendly name", pending.friendlyName()));
            }
            if (pending.keyId() != null) {
                attributes.add(new CertificateInfo.Row("Local key ID", pending.keyId()));
                Integer certificateIndex = certificateByKeyId.get(pending.keyId());
                if (certificateIndex != null) {
                    attributes.add(new CertificateInfo.Row("Paired certificate", CertificateInfo.displayName(
                            builder.certificates().get(certificateIndex).getCertificate())));
                }
            }
            attributes.add(new CertificateInfo.Row("Protection", pending.protection()));
            String algorithm = "Encrypted";
            int keySize = -1;
            if (pending.decrypted() != null) {
                PemDocumentParser.KeyDescription description =
                        PemDocumentParser.describePrivateKey(pending.decrypted(), builder);
                algorithm = description.algorithm();
                keySize = description.keySize();
            }
            builder.addKey(new KeyEntry(builder.nextKeyIndex(), "PKCS#12", algorithm, keySize,
                    pending.stillEncrypted(), pending.friendlyName(), attributes));
        }

        boolean lockedContent = decryptedParts < encryptedParts
                || pendingKeys.stream().anyMatch(PendingKey::stillEncrypted);
        boolean passwordWorks = Boolean.TRUE.equals(macValid) || (macValid == null && !lockedContent);
        if (passwordWorks) {
            boolean anythingProtected = macValid != null || encryptedParts > 0
                    || pendingKeys.stream().anyMatch(key -> !key.protection().equals("not encrypted"));
            builder.passwordState(anythingProtected ? PemDocument.PasswordState.ACCEPTED
                    : PemDocument.PasswordState.NOT_NEEDED);
            rows.add(new CertificateInfo.Row("Password", !anythingProtected ? "not used"
                    : acceptedText));
            if (Boolean.TRUE.equals(macValid)) {
                rows.add(new CertificateInfo.Row("MAC check", "valid"));
            }
        } else {
            builder.passwordState(userPassword ? PemDocument.PasswordState.REJECTED : PemDocument.PasswordState.REQUIRED);
            rows.add(new CertificateInfo.Row("Password", userPassword
                    ? "rejected: the password does not match"
                    : "required: neither the empty password nor 'changeit' matched"));
            if (Boolean.FALSE.equals(macValid)) {
                rows.add(new CertificateInfo.Row("MAC check", "not verified (wrong or missing password)"));
            }
        }
        if (passwordWorks && lockedContent) {
            builder.warn("Some PKCS#12 content could not be decrypted although the password was accepted.");
        }
        protections.forEach(protection -> rows.add(new CertificateInfo.Row("Encryption", protection)));
        if (encryptedParts > decryptedParts) {
            rows.add(new CertificateInfo.Row("Locked content", (encryptedParts - decryptedParts)
                    + " encrypted certificate container(s) need the password"));
        }
        rows.add(new CertificateInfo.Row("Certificates", String.valueOf(certificateBags)));
        rows.add(new CertificateInfo.Row("Private keys", String.valueOf(pendingKeys.size())));

        String subtitle = certificateBags + (certificateBags == 1 ? " certificate" : " certificates") + ", "
                + pendingKeys.size() + (pendingKeys.size() == 1 ? " key" : " keys")
                + (builder.build().isPasswordNeeded() ? " · password required" : "");
        builder.addItem(0, new InfoItem(InfoItem.Kind.CONTAINER, "PKCS#12 container", subtitle,
                builder.build().isPasswordNeeded() ? InfoItem.Status.WARNING : InfoItem.Status.OK,
                rows, -1, asn1Outline(pfx)));
        return builder.build();
    }

    private static PKCS12SafeBagFactory decryptSafeContents(ContentInfo content, List<InputDecryptorProvider> decryptors) {
        for (InputDecryptorProvider decryptor : decryptors) {
            try {
                return new PKCS12SafeBagFactory(content, decryptor);
            } catch (Exception ignored) {
                // Try the next decryptor; failure is reported through the password state.
            }
        }
        return null;
    }

    private static PrivateKeyInfo decryptKey(PKCS8EncryptedPrivateKeyInfo encrypted, List<InputDecryptorProvider> decryptors) {
        for (InputDecryptorProvider decryptor : decryptors) {
            try {
                return encrypted.decryptPrivateKeyInfo(decryptor);
            } catch (Exception ignored) {
                // Try the next decryptor; failure is reported through the password state.
            }
        }
        return null;
    }

    private static String friendlyName(PKCS12SafeBag bag) {
        ASN1Encodable value = attribute(bag, PKCSObjectIdentifiers.pkcs_9_at_friendlyName.getId());
        return value instanceof ASN1String string ? string.getString() : null;
    }

    private static String localKeyId(PKCS12SafeBag bag) {
        ASN1Encodable value = attribute(bag, PKCSObjectIdentifiers.pkcs_9_at_localKeyId.getId());
        return value instanceof ASN1OctetString octets ? Hex.toHexString(octets.getOctets()).toUpperCase() : null;
    }

    private static ASN1Encodable attribute(PKCS12SafeBag bag, String oid) {
        Attribute[] attributes = bag.getAttributes();
        if (attributes == null) {
            return null;
        }
        for (Attribute attribute : attributes) {
            if (attribute.getAttrType().getId().equals(oid) && attribute.getAttrValues().size() > 0) {
                return attribute.getAttrValues().getObjectAt(0);
            }
        }
        return null;
    }

    private static String asn1Outline(Pfx pfx) {
        try {
            return ASN1Dump.dumpAsString(pfx, false);
        } catch (RuntimeException exception) {
            return "Unable to dump PKCS#12 ASN.1: " + exception.getMessage();
        }
    }

    private record PendingKey(
            String friendlyName,
            String keyId,
            String protection,
            PrivateKeyInfo decrypted,
            boolean stillEncrypted
    ) {
    }
}
