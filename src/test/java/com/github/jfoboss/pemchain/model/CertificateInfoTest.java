package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public final class CertificateInfoTest {

    @Test
    public void listsSanDnsNamesAndExplainsWildcards() throws Exception {
        GeneralNames san = new GeneralNames(new GeneralName[]{
                new GeneralName(GeneralName.dNSName, "*.example.test"),
                new GeneralName(GeneralName.dNSName, "api.example.test"),
                new GeneralName(GeneralName.dNSName, "API.EXAMPLE.TEST"),
                new GeneralName(GeneralName.iPAddress, "192.0.2.10"),
                new GeneralName(GeneralName.rfc822Name, "admin@example.test")
        });
        X509Certificate certificate = certificate("CN=ignored.example.test", san);

        List<CertificateInfo.DomainName> names = CertificateInfo.domainNames(certificate);

        assertEquals(List.of("*.example.test", "api.example.test"),
                names.stream().map(CertificateInfo.DomainName::name).toList());
        assertEquals("SAN (dNSName)", names.get(0).source());
        assertEquals("One subdomain level; not the base domain", names.get(0).coverage());
        assertEquals("Exact DNS name", names.get(1).coverage());
    }

    @Test
    public void usesCommonNameOnlyWhenSanExtensionIsAbsent() throws Exception {
        X509Certificate legacy = certificate("CN=legacy.example.test", null);
        X509Certificate sanWithoutDns = certificate("CN=legacy.example.test",
                new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier,
                        "https://service.example.test/")));
        X509Certificate ca = certificate("CN=Example Root", null);

        List<CertificateInfo.DomainName> fallback = CertificateInfo.domainNames(legacy);
        assertEquals(1, fallback.size());
        assertEquals("legacy.example.test", fallback.get(0).name());
        assertEquals("Common Name (legacy)", fallback.get(0).source());
        assertEquals("Fallback only; modern hostname verification uses SAN", fallback.get(0).coverage());
        assertTrue(CertificateInfo.domainNames(sanWithoutDns).isEmpty());
        assertTrue(CertificateInfo.domainNames(ca).isEmpty());
    }

    private static X509Certificate certificate(String subject, GeneralNames san) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keys = generator.generateKeyPair();
        Instant now = Instant.parse("2026-12-09T12:00:00Z");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                new X500Name(subject), BigInteger.valueOf(91001), Date.from(now.minusSeconds(60)),
                Date.from(now.plusSeconds(86400)), new X500Name(subject), keys.getPublic());
        if (san != null) {
            builder.addExtension(Extension.subjectAlternativeName, false, san);
        }
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(keys.getPrivate());
        X509CertificateHolder holder = builder.build(signer);
        return new JcaX509CertificateConverter().getCertificate(holder);
    }
}
