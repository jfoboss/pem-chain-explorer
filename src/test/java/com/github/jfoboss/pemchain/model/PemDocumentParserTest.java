package com.github.jfoboss.pemchain.model;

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
import java.time.Instant;
import java.util.Date;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class PemDocumentParserTest {
    private static final Instant NOW = Instant.parse("2026-12-09T12:00:00Z");

    @Test
    public void parsesBundleAndBuildsVerifiedChain() throws Exception {
        KeyPair rootKeys = rsaKeys();
        KeyPair intermediateKeys = rsaKeys();
        KeyPair leafKeys = rsaKeys();
        X509Certificate root = certificate("CN=Test Root", "CN=Test Root", rootKeys.getPublic(),
                rootKeys.getPrivate(), true, 1001, NOW.minusSeconds(86400), NOW.plusSeconds(86400L * 3650));
        X509Certificate intermediate = certificate("CN=Test Intermediate", "CN=Test Root", intermediateKeys.getPublic(),
                rootKeys.getPrivate(), true, 1002, NOW.minusSeconds(86400), NOW.plusSeconds(86400L * 1000));
        X509Certificate leaf = certificate("CN=service.example.test", "CN=Test Intermediate", leafKeys.getPublic(),
                intermediateKeys.getPrivate(), false, 1003, NOW.minusSeconds(86400), NOW.plusSeconds(86400L * 90));

        PemDocument document = new PemDocumentParser().parse(pem(leaf, intermediate, root, leafKeys.getPrivate()));
        assertEquals(3, document.getCertificates().size());
        assertEquals(1, document.getKeys().size());
        assertEquals("RSA", document.getKeys().get(0).getAlgorithm());
        assertEquals(2048, document.getKeys().get(0).getKeySize());

        ChainAnalysis analysis = ChainAnalysis.analyze(document);
        AnalyzedCertificate analyzedLeaf = analysis.getCertificates().get(0);
        AnalyzedCertificate analyzedIntermediate = analysis.getCertificates().get(1);
        AnalyzedCertificate analyzedRoot = analysis.getCertificates().get(2);
        assertEquals(1, analyzedLeaf.getParentIndex());
        assertEquals(2, analyzedIntermediate.getParentIndex());
        assertEquals(List.of(1), analyzedRoot.getChildren());
        assertEquals(List.of(0), analyzedIntermediate.getChildren());
        assertTrue(analyzedRoot.isSelfSigned());
        assertEquals(AnalyzedCertificate.SignatureStatus.VALID, analyzedLeaf.getSignatureStatus());
        assertTrue(analysis.isChainComplete(analyzedLeaf));
        assertEquals("service.example.test → Test Intermediate → Test Root",
                CertificateInfo.chainText(analyzedLeaf, analysis));
        assertTrue(CertificateInfo.details(analyzedLeaf, analysis, NOW).stream()
                .anyMatch(row -> row.field().equals("SPKI SHA-256") && row.value().length() == 64));
        assertTrue(CertificateInfo.extensions(leaf).stream()
                .anyMatch(extension -> extension.getOid().equals(Extension.subjectAlternativeName.getId())));
    }

    @Test
    public void buildsCrossSignedBundleWithoutHidingVerifiedLinks() throws Exception {
        KeyPair absentRootKeys = rsaKeys();
        KeyPair bridgeKeys = rsaKeys();
        KeyPair crossRootKeys = rsaKeys();
        KeyPair issuingKeys = rsaKeys();
        KeyPair leafKeys = rsaKeys();

        X509Certificate bridge = certificate("CN=Legacy Bridge", "CN=Absent External Root",
                bridgeKeys.getPublic(), absentRootKeys.getPrivate(), true, 5001,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000));
        X509Certificate crossRoot = certificate("CN=Cross Root", "CN=Legacy Bridge",
                crossRootKeys.getPublic(), bridgeKeys.getPrivate(), true, 5002,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000));
        X509Certificate issuing = certificate("CN=Issuing CA", "CN=Cross Root",
                issuingKeys.getPublic(), crossRootKeys.getPrivate(), true, 5003,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000));
        X509Certificate leaf = certificate("CN=service.example.test", "CN=Issuing CA",
                leafKeys.getPublic(), issuingKeys.getPrivate(), false, 5004,
                NOW.minusSeconds(1000), NOW.plusSeconds(100000));

        PemDocument document = new PemDocumentParser().parse(pem(leaf, issuing, crossRoot, bridge));
        ChainAnalysis analysis = ChainAnalysis.analyze(document);

        assertEquals(List.of(3), analysis.getRoots());
        assertEquals(List.of(0), analysis.getCertificates().get(1).getChildren());
        assertEquals(List.of(1), analysis.getCertificates().get(2).getChildren());
        assertEquals(List.of(2), analysis.getCertificates().get(3).getChildren());
        assertEquals(4, analysis.getChain(analysis.getCertificates().get(0)).size());
        assertEquals(AnalyzedCertificate.SignatureStatus.VALID,
                analysis.getCertificates().get(0).getSignatureStatus());
        assertTrue(analysis.getCertificates().get(3).isMissingIssuer());
        assertFalse(analysis.isChainComplete(analysis.getCertificates().get(0)));
        assertEquals("service.example.test → Issuing CA → Cross Root → Legacy Bridge → issuer not found",
                CertificateInfo.chainText(analysis.getCertificates().get(0), analysis));
    }

    @Test
    public void reportsMissingIssuerInsteadOfClaimingTrust() throws Exception {
        KeyPair issuerKeys = rsaKeys();
        KeyPair leafKeys = rsaKeys();
        X509Certificate leaf = certificate("CN=lonely.example.test", "CN=Absent Root", leafKeys.getPublic(),
                issuerKeys.getPrivate(), false, 2001, NOW.minusSeconds(100), NOW.plusSeconds(10000));

        ChainAnalysis analysis = ChainAnalysis.analyze(new PemDocumentParser().parse(pem(leaf)));
        AnalyzedCertificate analyzed = analysis.getCertificates().get(0);
        assertTrue(analyzed.isMissingIssuer());
        assertEquals(AnalyzedCertificate.SignatureStatus.NOT_VERIFIED, analyzed.getSignatureStatus());
        assertFalse(analysis.isChainComplete(analyzed));
        assertTrue(analyzed.getIssues().get(0).contains("Absent Root"));
    }

    @Test
    public void rejectsWrongIssuerSignatureEvenWhenDistinguishedNameMatches() throws Exception {
        KeyPair rootKeys = rsaKeys();
        KeyPair wrongSigner = rsaKeys();
        KeyPair leafKeys = rsaKeys();
        X509Certificate root = certificate("CN=Test Root", "CN=Test Root", rootKeys.getPublic(),
                rootKeys.getPrivate(), true, 3001, NOW.minusSeconds(100), NOW.plusSeconds(10000));
        X509Certificate leaf = certificate("CN=bad.example.test", "CN=Test Root", leafKeys.getPublic(),
                wrongSigner.getPrivate(), false, 3002, NOW.minusSeconds(100), NOW.plusSeconds(10000));

        ChainAnalysis analysis = ChainAnalysis.analyze(new PemDocumentParser().parse(pem(leaf, root)));
        AnalyzedCertificate analyzed = analysis.getCertificates().get(0);
        assertEquals(AnalyzedCertificate.SignatureStatus.INVALID, analyzed.getSignatureStatus());
        assertEquals(-1, analyzed.getParentIndex());
        assertFalse(analysis.isChainComplete(analyzed));
    }

    @Test
    public void checksTemporalValidityAndCaConstraints() throws Exception {
        KeyPair notCaKeys = rsaKeys();
        KeyPair leafKeys = rsaKeys();
        X509Certificate notCa = certificate("CN=Not a CA", "CN=Not a CA", notCaKeys.getPublic(),
                notCaKeys.getPrivate(), false, 4001, NOW.minusSeconds(100), NOW.plusSeconds(10000));
        X509Certificate expiredLeaf = certificate("CN=expired.example.test", "CN=Not a CA", leafKeys.getPublic(),
                notCaKeys.getPrivate(), false, 4002, NOW.minusSeconds(20000), NOW.minusSeconds(10000));

        PemDocument document = new PemDocumentParser().parse(pem(expiredLeaf, notCa));
        ChainAnalysis analysis = ChainAnalysis.analyze(document);
        AnalyzedCertificate analyzed = analysis.getCertificates().get(0);
        assertTrue(analyzed.getIssues().contains("Issuer certificate is not a CA"));
        assertEquals(CertificateInfo.TemporalStatus.EXPIRED,
                CertificateInfo.temporalStatus(expiredLeaf, NOW));
        assertEquals(100, CertificateInfo.percentUsed(expiredLeaf, NOW));
        assertFalse(analysis.isChainComplete(analyzed));
    }

    private static KeyPair rsaKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static X509Certificate certificate(
            String subject,
            String issuer,
            PublicKey publicKey,
            PrivateKey signingKey,
            boolean ca,
            long serial,
            Instant notBefore,
            Instant notAfter
    ) throws Exception {
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                new X500Name(issuer), BigInteger.valueOf(serial), Date.from(notBefore), Date.from(notAfter),
                new X500Name(subject), publicKey);
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        if (ca) {
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        } else {
            builder.addExtension(Extension.keyUsage, true,
                    new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
            builder.addExtension(Extension.subjectAlternativeName, false,
                    new GeneralNames(new GeneralName(GeneralName.dNSName, "example.test")));
        }
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(signingKey);
        X509CertificateHolder holder = builder.build(signer);
        return new JcaX509CertificateConverter().getCertificate(holder);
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
