package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Test;

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Date;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public final class GostCertificateTest {
    private static final Instant NOW = Instant.parse("2026-12-09T12:00:00Z");

    @Test
    public void buildsVerifiedGost2012_512ChainAndReadsPrivateKey() throws Exception {
        KeyPair rootKeys = gost2012Keys(512);
        KeyPair intermediateKeys = gost2012Keys(512);
        KeyPair leafKeys = gost2012Keys(512);
        X509Certificate root = certificate("CN=Synthetic GOST Root", "CN=Synthetic GOST Root",
                rootKeys.getPublic(), rootKeys.getPrivate(), true, 6101, 512,
                "GOST3411-2012-512WITHECGOST3410-2012-512");
        X509Certificate intermediate = certificate("CN=Synthetic GOST Intermediate", "CN=Synthetic GOST Root",
                intermediateKeys.getPublic(), rootKeys.getPrivate(), true, 6102, 512,
                "GOST3411-2012-512WITHECGOST3410-2012-512");
        X509Certificate leaf = certificate("CN=gost.example.test", "CN=Synthetic GOST Intermediate",
                leafKeys.getPublic(), intermediateKeys.getPrivate(), false, 6103, 512,
                "GOST3411-2012-512WITHECGOST3410-2012-512");

        PemDocument document = new PemDocumentParser().parse("Synthetic certificate labels:\n"
                + pem(leaf, intermediate, root, leafKeys.getPrivate()));
        assertEquals(3, document.getCertificates().size());
        assertEquals(1, document.getKeys().size());
        assertTrue(document.getWarnings().isEmpty());
        assertEquals("GOST R 34.10-2012-512", document.getKeys().get(0).getAlgorithm());
        assertEquals(512, document.getKeys().get(0).getKeySize());

        ChainAnalysis analysis = ChainAnalysis.analyze(document);
        AnalyzedCertificate analyzedLeaf = analysis.getCertificates().get(0);
        assertEquals(1, analyzedLeaf.getParentIndex());
        assertEquals(2, analysis.getCertificates().get(1).getParentIndex());
        assertEquals(AnalyzedCertificate.SignatureStatus.VALID, analyzedLeaf.getSignatureStatus());
        assertTrue(analysis.getCertificates().get(2).isSelfSigned());
        assertTrue(analysis.isChainComplete(analyzedLeaf));
        assertEquals("gost.example.test → Synthetic GOST Intermediate → Synthetic GOST Root",
                CertificateInfo.chainText(analyzedLeaf, analysis));
        assertEquals("GOST R 34.10-2012-512 512",
                CertificateInfo.publicKeyDescription(leaf.getPublicKey()));
        assertTrue(CertificateInfo.details(analyzedLeaf, analysis, NOW).stream()
                .anyMatch(row -> row.field().equals("Signature algorithm")
                        && row.value().startsWith("GOST R 34.11-2012-512 with GOST R 34.10-2012-512")));
        assertTrue(CertificateInfo.extensions(leaf).stream()
                .anyMatch(extension -> extension.getOid().equals("1.2.643.100.111")
                        && extension.getName().equals("Subject signature tool")
                        && extension.getSummary().equals("Synthetic test signature tool")));
    }

    @Test
    public void buildsVerifiedGost2012_256Chain() throws Exception {
        KeyPair rootKeys = gost2012Keys(256);
        KeyPair leafKeys = gost2012Keys(256);
        X509Certificate root = certificate("CN=Synthetic GOST 256 Root", "CN=Synthetic GOST 256 Root",
                rootKeys.getPublic(), rootKeys.getPrivate(), true, 6201, 256,
                "GOST3411-2012-256WITHECGOST3410-2012-256");
        X509Certificate leaf = certificate("CN=gost256.example.test", "CN=Synthetic GOST 256 Root",
                leafKeys.getPublic(), rootKeys.getPrivate(), false, 6202, 256,
                "GOST3411-2012-256WITHECGOST3410-2012-256");

        ChainAnalysis analysis = ChainAnalysis.analyze(new PemDocumentParser().parse(pem(leaf, root)));
        AnalyzedCertificate analyzedLeaf = analysis.getCertificates().get(0);
        assertEquals(1, analyzedLeaf.getParentIndex());
        assertEquals(AnalyzedCertificate.SignatureStatus.VALID, analyzedLeaf.getSignatureStatus());
        assertTrue(analysis.isChainComplete(analyzedLeaf));
        assertEquals("GOST R 34.10-2012-256 256",
                CertificateInfo.publicKeyDescription(leaf.getPublicKey()));
    }

    @Test
    public void buildsVerifiedGost2001Chain() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ECGOST3410", CryptoProviders.bouncyCastle());
        generator.initialize(new ECGenParameterSpec("GostR3410-2001-CryptoPro-A"));
        KeyPair rootKeys = generator.generateKeyPair();
        KeyPair leafKeys = generator.generateKeyPair();
        X509Certificate root = certificate("CN=Synthetic GOST 2001 Root", "CN=Synthetic GOST 2001 Root",
                rootKeys.getPublic(), rootKeys.getPrivate(), true, 6301, 256, "GOST3411WITHECGOST3410");
        X509Certificate leaf = certificate("CN=gost2001.example.test", "CN=Synthetic GOST 2001 Root",
                leafKeys.getPublic(), rootKeys.getPrivate(), false, 6302, 256, "GOST3411WITHECGOST3410");

        ChainAnalysis analysis = ChainAnalysis.analyze(new PemDocumentParser().parse(pem(leaf, root)));
        AnalyzedCertificate analyzedLeaf = analysis.getCertificates().get(0);
        assertEquals(1, analyzedLeaf.getParentIndex());
        assertEquals(AnalyzedCertificate.SignatureStatus.VALID, analyzedLeaf.getSignatureStatus());
        assertTrue(analysis.isChainComplete(analyzedLeaf));
        assertEquals("GOST R 34.10-2001 256", CertificateInfo.publicKeyDescription(leaf.getPublicKey()));
    }

    private static KeyPair gost2012Keys(int bits) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ECGOST3410-2012", CryptoProviders.bouncyCastle());
        generator.initialize(new ECGenParameterSpec("Tc26-Gost-3410-12-" + bits + "-paramSetA"));
        return generator.generateKeyPair();
    }

    private static X509Certificate certificate(
            String subject,
            String issuer,
            PublicKey publicKey,
            PrivateKey signingKey,
            boolean ca,
            long serial,
            int publicKeyBits,
            String signatureAlgorithm
    ) throws Exception {
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                new X500Name(issuer), BigInteger.valueOf(serial), Date.from(NOW.minusSeconds(1000)),
                Date.from(NOW.plusSeconds(100000)), new X500Name(subject), publicKey);
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        if (ca) {
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        } else {
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            builder.addExtension(Extension.subjectAlternativeName, false,
                    new GeneralNames(new GeneralName(GeneralName.dNSName, "example.test")));
            builder.addExtension(new ASN1ObjectIdentifier("1.2.643.100.111"), false,
                    new DERUTF8String("Synthetic test signature tool"));
        }
        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithm)
                .setProvider(CryptoProviders.bouncyCastle())
                .build(signingKey);
        X509CertificateHolder holder = builder.build(signer);
        X509Certificate certificate = new JcaX509CertificateConverter()
                .setProvider(CryptoProviders.bouncyCastle())
                .getCertificate(holder);
        assertEquals(publicKeyBits, PemDocumentParser.keySize(certificate.getPublicKey()));
        return certificate;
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
