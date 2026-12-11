package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.util.encoders.Base64;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public final class ContainerFormatsTest {
    private static final Instant NOW = Instant.now();
    private static final byte[] DATA = "Signed document body\n".getBytes(StandardCharsets.UTF_8);

    // --- PKCS#12 -----------------------------------------------------------------------------

    @Test
    public void pkcs12NeedsPasswordThenShowsChainAndPairedKey() throws Exception {
        Fixture fixture = new Fixture();
        byte[] pfx = keyStore("PKCS12", "secret", fixture);
        assertEquals(CryptoDocumentLoader.Format.PKCS12, CryptoDocumentLoader.detect(pfx));

        PemDocument locked = new CryptoDocumentLoader().load(pfx);
        assertEquals(PemDocument.PasswordState.REQUIRED, locked.getPasswordState());
        assertTrue(locked.isPasswordNeeded());
        assertEquals(1, locked.getKeys().size());
        assertTrue(locked.getKeys().get(0).isEncrypted());
        assertEquals(InfoItem.Kind.CONTAINER, locked.getItems().get(0).kind());

        PemDocument wrong = new CryptoDocumentLoader().load(pfx, LoadOptions.NONE.withPassword("nope".toCharArray()));
        assertEquals(PemDocument.PasswordState.REJECTED, wrong.getPasswordState());

        PemDocument unlocked = new CryptoDocumentLoader().load(pfx, LoadOptions.NONE.withPassword("secret".toCharArray()));
        assertEquals("PKCS#12", unlocked.getFormat());
        assertEquals(PemDocument.PasswordState.ACCEPTED, unlocked.getPasswordState());
        assertEquals(2, unlocked.getCertificates().size());
        KeyEntry key = unlocked.getKeys().get(0);
        assertFalse(key.isEncrypted());
        assertEquals("RSA", key.getAlgorithm());
        assertEquals(2048, key.getKeySize());
        assertEquals("server", key.getLabel());
        assertTrue(row(key.getAttributes(), "Paired certificate").contains("signed.example.test"));
        assertEquals("valid", row(unlocked.getItems().get(0).rows(), "MAC check"));

        ChainAnalysis analysis = ChainAnalysis.analyze(unlocked);
        int leaf = indexOf(unlocked, "signed.example.test");
        assertEquals(leaf, analysis.preferredCertificate(List.of(0, 1)));
    }

    @Test
    public void pkcs12WithEmptyPasswordFromOpenSslOpensWithoutPrompt() throws Exception {
        PemDocument document = new CryptoDocumentLoader().load(resource("openssl-empty-password.p12"));
        assertEquals(PemDocument.PasswordState.ACCEPTED, document.getPasswordState());
        assertEquals(1, document.getCertificates().size());
        assertEquals("EC", document.getKeys().get(0).getAlgorithm());
        assertEquals("valid", row(document.getItems().get(0).rows(), "MAC check"));
        assertTrue(row(document.getItems().get(0).rows(), "Encryption").contains("AES-256-CBC"));
    }

    @Test
    public void legacyPkcs12ReportsWeakEncryption() throws Exception {
        byte[] bytes = resource("openssl-legacy-secret.p12");
        PemDocument locked = new CryptoDocumentLoader().load(bytes);
        assertTrue(locked.isPasswordNeeded());
        String encryption = String.join(" | ", locked.getItems().get(0).rows().stream()
                .filter(row -> row.field().equals("Encryption")).map(CertificateInfo.Row::value).toList());
        assertTrue(encryption, encryption.contains("RC2-40 (weak)"));

        PemDocument unlocked = new CryptoDocumentLoader().load(bytes, LoadOptions.NONE.withPassword("secret".toCharArray()));
        assertEquals(1, unlocked.getCertificates().size());
        assertEquals("fixture", unlocked.getKeys().get(0).getLabel());
    }

    @Test
    public void pkcs12WithJavaDefaultPasswordOpensWithoutPrompt() throws Exception {
        byte[] pfx = keyStore("PKCS12", "changeit", new Fixture());
        PemDocument document = new CryptoDocumentLoader().load(pfx);
        assertEquals(PemDocument.PasswordState.ACCEPTED, document.getPasswordState());
        assertTrue(row(document.getItems().get(0).rows(), "Password").contains("changeit"));
    }

    // --- Java key stores ---------------------------------------------------------------------

    @Test
    public void jksIsListedWithoutPasswordAndVerifiedWithIt() throws Exception {
        Fixture fixture = new Fixture();
        byte[] jks = keyStore("JKS", "storepass", fixture);
        assertEquals(CryptoDocumentLoader.Format.JKS, CryptoDocumentLoader.detect(jks));

        PemDocument listed = new CryptoDocumentLoader().load(jks);
        assertEquals(PemDocument.PasswordState.OPTIONAL, listed.getPasswordState());
        assertTrue(listed.canUsePassword());
        assertFalse(listed.isPasswordNeeded());
        assertEquals(3, listed.getCertificates().size());
        assertEquals("server", listed.getKeys().get(0).getLabel());
        assertEquals("RSA", listed.getKeys().get(0).getAlgorithm());
        assertTrue(listed.getCertificates().stream().anyMatch(entry -> "trusted certificate entry 'root'"
                .equals(entry.getSource().replaceAll(" \\(created .*\\)", ""))));

        PemDocument verified = new CryptoDocumentLoader().load(jks, LoadOptions.NONE.withPassword("storepass".toCharArray()));
        assertEquals(PemDocument.PasswordState.ACCEPTED, verified.getPasswordState());
        assertFalse(verified.getKeys().get(0).isEncrypted());

        PemDocument rejected = new CryptoDocumentLoader().load(jks, LoadOptions.NONE.withPassword("bad".toCharArray()));
        assertEquals(PemDocument.PasswordState.REJECTED, rejected.getPasswordState());
        assertEquals(3, rejected.getCertificates().size());
        assertEquals(InfoItem.Status.ERROR, rejected.getItems().get(0).status());
    }

    // --- CMS / PKCS#7 ------------------------------------------------------------------------

    @Test
    public void detachedSignatureIsCheckedOnlyWhenTheDataIsProvided() throws Exception {
        Fixture fixture = new Fixture();
        byte[] signature = sign(fixture, false, false, null);
        assertEquals(CryptoDocumentLoader.Format.CMS, CryptoDocumentLoader.detect(signature));

        PemDocument withoutData = new CryptoDocumentLoader().load(signature);
        assertTrue(withoutData.isDetachedSignature());
        InfoItem signer = signer(withoutData);
        assertEquals(InfoItem.Status.WARNING, signer.status());
        assertEquals("valid (over signed attributes)", row(signer.rows(), "Signature value"));
        assertEquals("signed.example.test", CertificateInfo.displayName(
                withoutData.getCertificates().get(signer.certificateIndex()).getCertificate()));

        PemDocument withData = new CryptoDocumentLoader().load(signature,
                LoadOptions.NONE.withDetachedContent(DATA, "document.txt"));
        assertEquals(InfoItem.Status.OK, signer(withData).status());
        assertEquals("matches document.txt", row(signer(withData).rows(), "Content digest"));
        assertEquals(InfoItem.Status.OK, withData.getItems().get(0).status());

        PemDocument tampered = new CryptoDocumentLoader().load(signature,
                LoadOptions.NONE.withDetachedContent("other".getBytes(StandardCharsets.UTF_8), "other.txt"));
        assertEquals(InfoItem.Status.ERROR, signer(tampered).status());
        assertTrue(row(signer(tampered).rows(), "Verification").startsWith("INVALID"));
    }

    @Test
    public void attachedSignatureExposesEmbeddedContent() throws Exception {
        byte[] signature = sign(new Fixture(), true, false, null);
        PemDocument document = new CryptoDocumentLoader().load(signature);
        assertFalse(document.isDetachedSignature());
        assertArrayEquals(DATA, document.getEmbeddedContent());
        assertEquals(InfoItem.Status.OK, signer(document).status());
        assertEquals("text", row(document.getItems().get(0).rows(), "Content kind"));
        assertEquals("plain CMS (no signing-certificate attribute, so not CAdES)", row(signer(document).rows(), "Profile"));
    }

    @Test
    public void tamperedSignatureValueIsReportedAsInvalid() throws Exception {
        byte[] signature = sign(new Fixture(), true, false, null);
        CMSSignedData signed = new CMSSignedData(signature);
        SignerInformation original = signed.getSignerInfos().getSigners().iterator().next();
        org.bouncycastle.asn1.cms.SignerInfo info = original.toASN1Structure();
        byte[] broken = info.getEncryptedDigest().getOctets().clone();
        broken[broken.length - 1] ^= 0x01;
        org.bouncycastle.asn1.cms.SignerInfo brokenInfo = new org.bouncycastle.asn1.cms.SignerInfo(info.getSID(),
                info.getDigestAlgorithm(), info.getAuthenticatedAttributes(), info.getDigestEncryptionAlgorithm(),
                new org.bouncycastle.asn1.DEROctetString(broken), info.getUnauthenticatedAttributes());
        org.bouncycastle.asn1.cms.SignedData originalData = org.bouncycastle.asn1.cms.SignedData.getInstance(
                signed.toASN1Structure().getContent());
        org.bouncycastle.asn1.cms.SignedData brokenData = new org.bouncycastle.asn1.cms.SignedData(
                originalData.getDigestAlgorithms(), originalData.getEncapContentInfo(), originalData.getCertificates(),
                originalData.getCRLs(), new DERSet(brokenInfo));
        org.bouncycastle.asn1.cms.ContentInfo tampered = new org.bouncycastle.asn1.cms.ContentInfo(
                org.bouncycastle.asn1.cms.CMSObjectIdentifiers.signedData, brokenData);

        InfoItem signer = signer(new CryptoDocumentLoader().load(tampered.getEncoded()));
        assertEquals(InfoItem.Status.ERROR, signer.status());
        assertTrue(row(signer.rows(), "Signature value").startsWith("INVALID"));
    }

    @Test
    public void cadesTimeStampedSignatureIsRecognized() throws Exception {
        Fixture fixture = new Fixture();
        byte[] signature = sign(fixture, false, true, fixture);
        PemDocument document = new CryptoDocumentLoader().load(signature,
                LoadOptions.NONE.withDetachedContent(DATA, "document.txt"));
        InfoItem signer = signer(document);
        assertEquals(InfoItem.Status.OK, signer.status());
        assertEquals("CAdES-T (by attributes present)", row(signer.rows(), "Profile"));
        assertTrue(row(signer.rows(), "Signing certificate (v2)").startsWith("matches the signer certificate"));
        assertEquals("matches the signature value (SHA-256)", row(signer.rows(), "Time-stamp imprint"));
        assertTrue(row(signer.rows(), "Time-stamp signature").startsWith("valid, signed by Test TSA"));
        assertTrue(row(signer.rows(), "Certificate at signing time").contains("time-stamp"));
        assertTrue(indexOf(document, "Test TSA") >= 0);
    }

    @Test
    public void gost2012SignatureVerifies() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ECGOST3410-2012", CryptoProviders.bouncyCastle());
        generator.initialize(new ECGenParameterSpec("Tc26-Gost-3410-12-256-paramSetA"));
        KeyPair keys = generator.generateKeyPair();
        X509Certificate certificate = certificate("CN=gost-signer.example.test", "CN=gost-signer.example.test",
                keys.getPublic(), keys.getPrivate(), false, 77, "GOST3411-2012-256WITHECGOST3410-2012-256");
        CMSSignedDataGenerator cms = new CMSSignedDataGenerator();
        cms.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder()
                .setProvider(CryptoProviders.bouncyCastle()).build())
                .build(new JcaContentSignerBuilder("GOST3411-2012-256WITHECGOST3410-2012-256")
                        .setProvider(CryptoProviders.bouncyCastle()).build(keys.getPrivate()), certificate));
        cms.addCertificates(new JcaCertStore(List.of(certificate)));
        byte[] signature = cms.generate(new CMSProcessableByteArray(DATA), false).getEncoded();

        InfoItem signer = signer(new CryptoDocumentLoader().load(signature,
                LoadOptions.NONE.withDetachedContent(DATA, "document.txt")));
        assertEquals(row(signer.rows(), "Verification"), InfoItem.Status.OK, signer.status());
        assertTrue(row(signer.rows(), "Digest algorithm").startsWith("GOST R 34.11-2012-256"));
    }

    @Test
    public void certificateOnlyBundleInDerPemAndBareBase64() throws Exception {
        Fixture fixture = new Fixture();
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addCertificates(new JcaCertStore(List.of(fixture.leaf, fixture.intermediate, fixture.root)));
        byte[] p7b = generator.generate(new CMSProcessableByteArray(new byte[0]), false).getEncoded();

        StringWriter pem = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(pem)) {
            writer.writeObject(new org.bouncycastle.util.io.pem.PemObject("PKCS7", p7b));
        }
        String bareBase64 = Base64.toBase64String(p7b).replaceAll("(.{64})", "$1\n");

        for (byte[] bytes : List.of(p7b, pem.toString().getBytes(StandardCharsets.US_ASCII),
                bareBase64.getBytes(StandardCharsets.US_ASCII))) {
            PemDocument document = new CryptoDocumentLoader().load(bytes);
            assertEquals(3, document.getCertificates().size());
            assertEquals("PKCS#7 certificate bundle", document.getItems().get(0).title());
            assertFalse(document.isDetachedSignature());
            assertTrue(ChainAnalysis.analyze(document).isChainComplete(
                    ChainAnalysis.analyze(document).getCertificates().get(indexOf(document, "signed.example.test"))));
        }
    }

    @Test
    public void derCertificateIsDetected() throws Exception {
        Fixture fixture = new Fixture();
        byte[] der = fixture.leaf.getEncoded();
        assertEquals(CryptoDocumentLoader.Format.X509_DER, CryptoDocumentLoader.detect(der));
        PemDocument document = new CryptoDocumentLoader().load(der);
        assertEquals(1, document.getCertificates().size());
        assertEquals(List.of("signed.example.test"), CertificateInfo.domainNames(document.getCertificates().get(0)
                .getCertificate()).stream().map(CertificateInfo.DomainName::name).toList());
    }

    @Test
    public void unrelatedFilesAreNotClaimed() throws Exception {
        byte[] openPgpSignature = {(byte) 0x89, 0x01, 0x33, 0x04, 0x00, 0x01, 0x08, 0x00, 0x1d, 0x16, 0x21};
        byte[] armoredPgp = "-----BEGIN PGP SIGNATURE-----\n\niQEzBAABCAAdFiEE\n-----END PGP SIGNATURE-----\n"
                .getBytes(StandardCharsets.US_ASCII);
        for (byte[] bytes : List.of(openPgpSignature, armoredPgp, "plain notes".getBytes(StandardCharsets.UTF_8))) {
            assertEquals(CryptoDocumentLoader.Format.UNKNOWN, CryptoDocumentLoader.detect(bytes));
            try {
                new CryptoDocumentLoader().load(bytes);
                fail("Expected an unrecognized-file error");
            } catch (java.io.IOException expected) {
                assertTrue(expected.getMessage().startsWith("Unrecognized file"));
            }
        }
    }

    @Test
    public void preferredCertificateIsTheEndEntityNotTheTopOfTheChain() throws Exception {
        Fixture fixture = new Fixture();
        StringWriter text = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(text)) {
            writer.writeObject(fixture.root);
            writer.writeObject(fixture.intermediate);
            writer.writeObject(fixture.leaf);
        }
        PemDocument document = new PemDocumentParser().parse(text.toString());
        ChainAnalysis analysis = ChainAnalysis.analyze(document);
        assertEquals(List.of(0), analysis.getRoots());
        assertEquals(2, analysis.preferredCertificate(List.of(0, 1, 2)));
        assertEquals(0, analysis.preferredCertificate(List.of(1, 0)));
        assertEquals(-1, analysis.preferredCertificate(List.of()));
        assertNull(document.getEmbeddedContent());
    }

    // --- helpers -----------------------------------------------------------------------------

    private static final class Fixture {
        final KeyPair rootKeys = rsaKeys();
        final KeyPair intermediateKeys = rsaKeys();
        final KeyPair leafKeys = rsaKeys();
        final KeyPair tsaKeys = rsaKeys();
        final X509Certificate root;
        final X509Certificate intermediate;
        final X509Certificate leaf;
        final X509Certificate tsa;

        Fixture() throws Exception {
            root = certificate("CN=Test Root", "CN=Test Root", rootKeys.getPublic(), rootKeys.getPrivate(), true, 1, null);
            intermediate = certificate("CN=Test Intermediate", "CN=Test Root", intermediateKeys.getPublic(),
                    rootKeys.getPrivate(), true, 2, null);
            leaf = certificate("CN=signed.example.test", "CN=Test Intermediate", leafKeys.getPublic(),
                    intermediateKeys.getPrivate(), false, 3, null);
            tsa = timeStampAuthority(this);
        }
    }

    private static byte[] keyStore(String type, String password, Fixture fixture) throws Exception {
        KeyStore store = KeyStore.getInstance(type);
        store.load(null, null);
        store.setKeyEntry("server", fixture.leafKeys.getPrivate(), password.toCharArray(),
                new Certificate[]{fixture.leaf, fixture.intermediate});
        if (type.equals("JKS")) {
            store.setCertificateEntry("root", fixture.root);
        }
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        store.store(output, password.toCharArray());
        return output.toByteArray();
    }

    private static byte[] sign(Fixture fixture, boolean attached, boolean cades, Fixture timeStamp) throws Exception {
        JcaSignerInfoGeneratorBuilder builder = new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder()
                .setProvider(CryptoProviders.bouncyCastle()).build());
        if (cades) {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(fixture.leaf.getEncoded());
            ASN1EncodableVector attributes = new ASN1EncodableVector();
            attributes.add(new Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2,
                    new DERSet(new SigningCertificateV2(new ESSCertIDv2[]{new ESSCertIDv2(hash)}))));
            builder.setSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(new AttributeTable(attributes)));
        }
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(CryptoProviders.bouncyCastle()).build(fixture.leafKeys.getPrivate());
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addSignerInfoGenerator(builder.build(signer, fixture.leaf));
        generator.addCertificates(new JcaCertStore(List.of(fixture.leaf, fixture.intermediate)));
        CMSSignedData signed = generator.generate(new CMSProcessableByteArray(DATA), attached);
        if (timeStamp == null) {
            return signed.getEncoded();
        }
        SignerInformation original = signed.getSignerInfos().getSigners().iterator().next();
        TimeStampToken token = timeStampToken(timeStamp, MessageDigest.getInstance("SHA-256").digest(original.getSignature()));
        ASN1EncodableVector unsigned = new ASN1EncodableVector();
        unsigned.add(new Attribute(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken,
                new DERSet(token.toCMSSignedData().toASN1Structure())));
        SignerInformation stamped = SignerInformation.replaceUnsignedAttributes(original, new AttributeTable(unsigned));
        return CMSSignedData.replaceSigners(signed, new SignerInformationStore(stamped)).getEncoded();
    }

    private static TimeStampToken timeStampToken(Fixture fixture, byte[] imprint) throws Exception {
        TimeStampTokenGenerator generator = new TimeStampTokenGenerator(
                new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder()
                        .setProvider(CryptoProviders.bouncyCastle()).build())
                        .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider(CryptoProviders.bouncyCastle())
                                .build(fixture.tsaKeys.getPrivate()), fixture.tsa),
                new JcaDigestCalculatorProviderBuilder().setProvider(CryptoProviders.bouncyCastle()).build()
                        .get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
                new org.bouncycastle.asn1.ASN1ObjectIdentifier("1.2.3.4.1"));
        generator.addCertificates(new JcaCertStore(List.of(fixture.tsa)));
        TimeStampRequestGenerator requests = new TimeStampRequestGenerator();
        requests.setCertReq(true);
        TimeStampResponse response = new TimeStampResponseGenerator(generator, TSPAlgorithms.ALLOWED)
                .generate(requests.generate(TSPAlgorithms.SHA256, imprint, BigInteger.ONE), BigInteger.TEN, new Date());
        assertNotNull(response.getTimeStampToken());
        return response.getTimeStampToken();
    }

    private static X509Certificate timeStampAuthority(Fixture fixture) throws Exception {
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name("CN=Test Root"),
                BigInteger.valueOf(9), Date.from(NOW.minusSeconds(86400)), Date.from(NOW.plusSeconds(86400L * 365)),
                new X500Name("CN=Test TSA"), fixture.tsaKeys.getPublic());
        builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        return new JcaX509CertificateConverter().setProvider(CryptoProviders.bouncyCastle()).getCertificate(builder.build(
                new JcaContentSignerBuilder("SHA256withRSA").setProvider(CryptoProviders.bouncyCastle())
                        .build(fixture.rootKeys.getPrivate())));
    }

    private static X509Certificate certificate(
            String subject,
            String issuer,
            PublicKey publicKey,
            PrivateKey signingKey,
            boolean ca,
            long serial,
            String signatureAlgorithm
    ) throws Exception {
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name(issuer),
                BigInteger.valueOf(serial), Date.from(NOW.minusSeconds(86400)), Date.from(NOW.plusSeconds(86400L * 365)),
                new X500Name(subject), publicKey);
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        if (ca) {
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        } else {
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            builder.addExtension(Extension.subjectAlternativeName, false,
                    new GeneralNames(new GeneralName(GeneralName.dNSName, subject.substring(3))));
        }
        X509CertificateHolder holder = builder.build(new JcaContentSignerBuilder(
                signatureAlgorithm == null ? "SHA256withRSA" : signatureAlgorithm)
                .setProvider(CryptoProviders.bouncyCastle()).build(signingKey));
        return new JcaX509CertificateConverter().setProvider(CryptoProviders.bouncyCastle()).getCertificate(holder);
    }

    private static KeyPair rsaKeys() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception exception) {
            throw new IllegalStateException(exception);
        }
    }

    private static InfoItem signer(PemDocument document) {
        return document.getItems().stream().filter(item -> item.kind() == InfoItem.Kind.SIGNER).findFirst()
                .orElseThrow(() -> new AssertionError("no signer in " + document.getItems()));
    }

    private static String row(List<CertificateInfo.Row> rows, String field) {
        return rows.stream().filter(row -> row.field().equals(field)).map(CertificateInfo.Row::value).findFirst()
                .orElseThrow(() -> new AssertionError("no row '" + field + "' in " + rows));
    }

    private static int indexOf(PemDocument document, String displayName) {
        for (CertificateEntry entry : document.getCertificates()) {
            if (CertificateInfo.displayName(entry.getCertificate()).equals(displayName)) {
                return entry.getIndex();
            }
        }
        return -1;
    }

    private static byte[] resource(String name) throws Exception {
        try (InputStream input = ContainerFormatsTest.class.getResourceAsStream("/fixtures/" + name)) {
            assertNotNull("missing test resource " + name, input);
            return input.readAllBytes();
        }
    }
}
