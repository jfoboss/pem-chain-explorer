package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public final class TrustValidationTest {
    private static final Instant NOW = Instant.parse("2026-12-09T12:00:00Z");

    @Rule
    public final TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Test
    public void buildsTrustedPathUsingRootFromExternalJks() throws Exception {
        KeyPair rootKeys = rsaKeys();
        KeyPair intermediateKeys = rsaKeys();
        KeyPair leafKeys = rsaKeys();
        X509Certificate root = certificate("CN=Trust Test Root", "CN=Trust Test Root", rootKeys, rootKeys.getPrivate(),
                true, 7101, NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        X509Certificate intermediate = certificate("CN=Trust Test Intermediate", "CN=Trust Test Root",
                intermediateKeys, rootKeys.getPrivate(), true, 7102,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        X509Certificate leaf = certificate("CN=trusted.example.test", "CN=Trust Test Intermediate",
                leafKeys, intermediateKeys.getPrivate(), false, 7103,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        Path storePath = writeKeyStore("JKS", "trusted.jks", root);
        TrustStoreService.Store store = TrustStoreService.loadExternal(storePath, "changeit".toCharArray());

        PemDocument document = new PemDocumentParser().parse(pem(leaf, intermediate, root));
        TrustValidationReport report = TrustValidationService.validate(document, store, NOW);

        assertEquals(1, store.getAnchorCount());
        assertTrusted(report, 0, "trusted.example.test → Trust Test Intermediate → Trust Test Root");
        assertTrusted(report, 1, "Trust Test Intermediate → Trust Test Root");
        assertTrusted(report, 2, "Trust Test Root");
        assertTrue(report.storeLocation().endsWith("trusted.jks"));
    }

    @Test
    public void rejectsChainWhenItsRootIsAbsentFromSelectedStore() throws Exception {
        KeyPair trustedRootKeys = rsaKeys();
        KeyPair otherRootKeys = rsaKeys();
        KeyPair leafKeys = rsaKeys();
        X509Certificate trustedRoot = certificate("CN=Expected Root", "CN=Expected Root", trustedRootKeys,
                trustedRootKeys.getPrivate(), true, 7201,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        X509Certificate otherRoot = certificate("CN=Other Root", "CN=Other Root", otherRootKeys,
                otherRootKeys.getPrivate(), true, 7202,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        X509Certificate leaf = certificate("CN=untrusted.example.test", "CN=Expected Root", leafKeys,
                trustedRootKeys.getPrivate(), false, 7203,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        Path storePath = writeKeyStore("JKS", "other.jks", otherRoot);

        TrustValidationReport report = TrustValidationService.validate(
                new PemDocumentParser().parse(pem(leaf, trustedRoot)),
                TrustStoreService.loadExternal(storePath, "changeit".toCharArray()), NOW);

        assertEquals(TrustValidationResult.Status.NOT_TRUSTED, report.results().get(0).status());
        assertTrue(report.results().get(0).summary().contains("No trusted certification path"));
    }

    @Test
    public void rejectsExpiredLeafAndWrongIssuerSignature() throws Exception {
        KeyPair rootKeys = rsaKeys();
        KeyPair wrongSignerKeys = rsaKeys();
        KeyPair expiredKeys = rsaKeys();
        KeyPair invalidKeys = rsaKeys();
        X509Certificate root = certificate("CN=Time Root", "CN=Time Root", rootKeys, rootKeys.getPrivate(),
                true, 7301, NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        X509Certificate expired = certificate("CN=expired.example.test", "CN=Time Root", expiredKeys,
                rootKeys.getPrivate(), false, 7302, NOW.minusSeconds(20000), NOW.minusSeconds(10000),
                "SHA256withRSA");
        X509Certificate invalid = certificate("CN=invalid.example.test", "CN=Time Root", invalidKeys,
                wrongSignerKeys.getPrivate(), false, 7303,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        TrustStoreService.Store store = TrustStoreService.loadExternal(
                writeKeyStore("JKS", "time.jks", root), "changeit".toCharArray());

        TrustValidationReport report = TrustValidationService.validate(
                new PemDocumentParser().parse(pem(expired, invalid, root)), store, NOW);

        assertEquals(TrustValidationResult.Status.NOT_TRUSTED, report.results().get(0).status());
        assertTrue(report.results().get(0).summary().contains("validity period"));
        assertEquals(TrustValidationResult.Status.NOT_TRUSTED, report.results().get(1).status());
        assertTrusted(report, 2, "Time Root");
    }

    @Test
    public void loadsPemAndPkcs12TrustStores() throws Exception {
        KeyPair rootKeys = rsaKeys();
        X509Certificate root = certificate("CN=Portable Root", "CN=Portable Root", rootKeys, rootKeys.getPrivate(),
                true, 7401, NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        PemDocument document = new PemDocumentParser().parse(pem(root));

        Path pemPath = temporaryFolder.newFile("roots.pem").toPath();
        Files.writeString(pemPath, pem(root));
        TrustValidationReport pemReport = TrustValidationService.validate(document,
                TrustStoreService.loadExternal(pemPath, new char[0]), NOW);
        assertTrusted(pemReport, 0, "Portable Root");

        Path pkcs12Path = writeKeyStore("PKCS12", "roots.p12", root);
        TrustValidationReport pkcs12Report = TrustValidationService.validate(document,
                TrustStoreService.loadExternal(pkcs12Path, "changeit".toCharArray()), NOW);
        assertTrusted(pkcs12Report, 0, "Portable Root");
    }

    @Test
    public void validatesGostChainAgainstExternalCacerts() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ECGOST3410-2012", CryptoProviders.bouncyCastle());
        generator.initialize(new ECGenParameterSpec("Tc26-Gost-3410-12-512-paramSetA"));
        KeyPair rootKeys = generator.generateKeyPair();
        KeyPair leafKeys = generator.generateKeyPair();
        String algorithm = "GOST3411-2012-512WITHECGOST3410-2012-512";
        X509Certificate root = certificate("CN=Synthetic Trust GOST Root", "CN=Synthetic Trust GOST Root",
                rootKeys, rootKeys.getPrivate(), true, 7501,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), algorithm);
        X509Certificate leaf = certificate("CN=gost-trust.example.test", "CN=Synthetic Trust GOST Root",
                leafKeys, rootKeys.getPrivate(), false, 7502,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), algorithm);

        TrustValidationReport report = TrustValidationService.validate(
                new PemDocumentParser().parse(pem(leaf, root)),
                TrustStoreService.loadExternal(writeKeyStore("JKS", "gost.jks", root), "changeit".toCharArray()),
                NOW);

        assertTrusted(report, 0, "gost-trust.example.test → Synthetic Trust GOST Root");
    }

    /** Регресс: при javax.net.ssl.trustStoreType=JKS хранилище не открывалось, в Bouncy Castle нет JKS. */
    @Test
    public void opensKeyStoreTypeMissingFromBouncyCastle() throws Exception {
        assertEquals("JKS", TrustStoreService.keyStoreInstance("JKS").getType());
    }

    @Test
    public void loadsIdeRuntimeCacertsByDefault() throws Exception {
        TrustStoreService.Store store = TrustStoreService.loadIdeRuntime();
        assertTrue(store.getAnchorCount() > 0);
        assertTrue(Files.isRegularFile(Path.of(store.location())));
        assertTrue(store.description().startsWith("IDE Java runtime"));
    }

    @Test
    public void rejectsNonCaIntermediateDuringPkixValidation() throws Exception {
        KeyPair rootKeys = rsaKeys();
        KeyPair intermediateKeys = rsaKeys();
        KeyPair leafKeys = rsaKeys();
        X509Certificate root = certificate("CN=Constraint Root", "CN=Constraint Root", rootKeys,
                rootKeys.getPrivate(), true, 7601,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        X509Certificate intermediate = certificate("CN=Not a CA", "CN=Constraint Root", intermediateKeys,
                rootKeys.getPrivate(), false, 7602,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");
        X509Certificate leaf = certificate("CN=constraints.example.test", "CN=Not a CA", leafKeys,
                intermediateKeys.getPrivate(), false, 7603,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000), "SHA256withRSA");

        TrustValidationReport report = TrustValidationService.validate(
                new PemDocumentParser().parse(pem(leaf, intermediate, root)),
                TrustStoreService.loadExternal(writeKeyStore("JKS", "constraints.jks", root),
                        "changeit".toCharArray()), NOW);

        assertEquals(TrustValidationResult.Status.NOT_TRUSTED, report.results().get(0).status());
    }

    private static void assertTrusted(TrustValidationReport report, int index, String path) {
        TrustValidationResult result = report.results().get(index);
        assertEquals(result.details(), TrustValidationResult.Status.TRUSTED, result.status());
        assertEquals(path, result.pathText());
    }

    private Path writeKeyStore(String type, String fileName, X509Certificate root) throws Exception {
        KeyStore keyStore = KeyStore.getInstance(type);
        keyStore.load(null, null);
        keyStore.setCertificateEntry("synthetic-root", root);
        Path path = temporaryFolder.newFile(fileName).toPath();
        try (var output = Files.newOutputStream(path)) {
            keyStore.store(output, "changeit".toCharArray());
        }
        return path;
    }

    private static KeyPair rsaKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static X509Certificate certificate(
            String subject,
            String issuer,
            KeyPair subjectKeys,
            PrivateKey signingKey,
            boolean ca,
            long serial,
            Instant notBefore,
            Instant notAfter,
            String signatureAlgorithm
    ) throws Exception {
        PublicKey publicKey = subjectKeys.getPublic();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                new X500Name(issuer), BigInteger.valueOf(serial), Date.from(notBefore), Date.from(notAfter),
                new X500Name(subject), publicKey);
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(ca
                ? KeyUsage.keyCertSign | KeyUsage.cRLSign
                : KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithm)
                .setProvider(CryptoProviders.bouncyCastle())
                .build(signingKey);
        X509CertificateHolder holder = builder.build(signer);
        return new JcaX509CertificateConverter().setProvider(CryptoProviders.bouncyCastle()).getCertificate(holder);
    }

    private static String pem(Object... objects) throws Exception {
        StringWriter text = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(text)) {
            for (Object object : objects) {
                writer.writeObject(object);
            }
        }
        return text.toString();
    }
}
