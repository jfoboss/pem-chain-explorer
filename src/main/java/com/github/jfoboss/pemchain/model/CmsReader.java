package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.ess.ESSCertID;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificate;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.util.ASN1Dump;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSTypedData;
import org.bouncycastle.cms.KEKRecipientId;
import org.bouncycastle.cms.KeyAgreeRecipientId;
import org.bouncycastle.cms.KeyTransRecipientId;
import org.bouncycastle.cms.PasswordRecipientId;
import org.bouncycastle.cms.RecipientId;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.SignerId;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.ContentVerifier;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenInfo;
import org.bouncycastle.util.Selector;
import org.bouncycastle.util.Store;
import org.bouncycastle.util.encoders.Hex;

import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads CMS / PKCS#7 structures: signatures (.p7s, .sig, attached .p7m, CAdES), certificate-only
 * bundles (.p7b) and, descriptively, enveloped (encrypted) data.
 */
final class CmsReader {
    private static final String ID_AA = "1.2.840.113549.1.9.16.2.";
    private static final String SIGNATURE_TIME_STAMP = ID_AA + "14";
    private static final String SIGNATURE_POLICY = ID_AA + "15";
    private static final String COMMITMENT_TYPE = ID_AA + "16";
    private static final String CONTENT_TIME_STAMP = ID_AA + "20";
    private static final String COMPLETE_CERTIFICATE_REFS = ID_AA + "21";
    private static final String COMPLETE_REVOCATION_REFS = ID_AA + "22";
    private static final String CERTIFICATE_VALUES = ID_AA + "23";
    private static final String REVOCATION_VALUES = ID_AA + "24";
    private static final String ESC_TIME_STAMP = ID_AA + "25";
    private static final String CERT_CRL_TIME_STAMP = ID_AA + "26";
    private static final String ARCHIVE_TIME_STAMP_V2 = ID_AA + "48";
    private static final String ARCHIVE_TIME_STAMP_V3 = "0.4.0.1733.2.4";
    private static final String COUNTER_SIGNATURE = "1.2.840.113549.1.9.6";

    private static final Map<String, String> ATTRIBUTE_NAMES = Map.ofEntries(
            Map.entry("1.2.840.113549.1.9.3", "content-type"),
            Map.entry("1.2.840.113549.1.9.4", "message-digest"),
            Map.entry("1.2.840.113549.1.9.5", "signing-time"),
            Map.entry(COUNTER_SIGNATURE, "countersignature"),
            Map.entry("1.2.840.113549.1.9.15", "S/MIME capabilities"),
            Map.entry("1.2.840.113549.1.9.52", "CMS algorithm protection"),
            Map.entry(ID_AA + "12", "signing-certificate"),
            Map.entry(ID_AA + "47", "signing-certificate-v2"),
            Map.entry(SIGNATURE_TIME_STAMP, "signature time-stamp"),
            Map.entry(SIGNATURE_POLICY, "signature policy"),
            Map.entry(COMMITMENT_TYPE, "commitment type"),
            Map.entry(ID_AA + "17", "signer location"),
            Map.entry(ID_AA + "18", "signer attributes"),
            Map.entry(CONTENT_TIME_STAMP, "content time-stamp"),
            Map.entry(COMPLETE_CERTIFICATE_REFS, "complete certificate references"),
            Map.entry(COMPLETE_REVOCATION_REFS, "complete revocation references"),
            Map.entry(CERTIFICATE_VALUES, "certificate values"),
            Map.entry(REVOCATION_VALUES, "revocation values"),
            Map.entry(ESC_TIME_STAMP, "CAdES-C time-stamp"),
            Map.entry(CERT_CRL_TIME_STAMP, "certificate/CRL time-stamp"),
            Map.entry(ARCHIVE_TIME_STAMP_V2, "archive time-stamp v2"),
            Map.entry(ARCHIVE_TIME_STAMP_V3, "archive time-stamp v3")
    );

    void read(ContentInfo contentInfo, DocumentBuilder builder, LoadOptions options) throws IOException {
        ASN1ObjectIdentifier type = contentInfo.getContentType();
        if (CMSObjectIdentifiers.signedData.equals(type)) {
            readSigned(contentInfo, builder, options);
        } else if (CMSObjectIdentifiers.envelopedData.equals(type)) {
            readEnveloped(contentInfo, builder);
        } else {
            builder.addItem(new InfoItem(InfoItem.Kind.CONTAINER, "CMS " + AlgorithmNames.name(type.getId()),
                    "content type is not inspected", InfoItem.Status.NEUTRAL,
                    List.of(new CertificateInfo.Row("Content type", AlgorithmNames.nameWithOid(type.getId()))),
                    -1, dump(contentInfo, false)));
            builder.warn("CMS content type " + AlgorithmNames.nameWithOid(type.getId())
                    + " is shown without details; only SignedData and EnvelopedData are decoded.");
        }
    }

    private void readSigned(ContentInfo contentInfo, DocumentBuilder builder, LoadOptions options) throws IOException {
        CMSSignedData signed;
        try {
            signed = new CMSSignedData(contentInfo);
        } catch (CMSException | RuntimeException exception) {
            throw new IOException("Invalid CMS SignedData: " + PemDocumentParser.usefulMessage(exception), exception);
        }
        SignedData signedData = SignedData.getInstance(contentInfo.getContent());
        byte[] embedded = contentBytes(signed.getSignedContent());
        Collection<SignerInformation> signers = signed.getSignerInfos().getSigners();
        boolean certificatesOnly = signers.isEmpty();
        boolean detached = embedded == null && !certificatesOnly;
        byte[] content = embedded != null ? embedded : options.detachedContent();
        builder.detachedSignature(detached);
        if (embedded != null) {
            builder.embeddedContent(embedded);
        }

        Store<X509CertificateHolder> certificates = signed.getCertificates();
        for (X509CertificateHolder holder : certificates.getMatches(null)) {
            builder.addCertificateOnce(holder, "CMS certificate set");
        }

        int containerPosition = builder.itemCount();
        int valid = 0;
        int partial = 0;
        int failed = 0;
        int signerNumber = 0;
        Set<String> levels = new LinkedHashSet<>();
        for (SignerInformation signer : signers) {
            signerNumber++;
            SignerResult result = readSigner(signer, signerNumber, certificates, builder, content,
                    embedded != null ? "embedded content" : options.detachedContentName());
            levels.add(result.level());
            switch (result.verification()) {
                case VALID -> valid++;
                case PARTIAL -> partial++;
                default -> failed++;
            }
        }

        List<CertificateInfo.Row> rows = new ArrayList<>();
        rows.add(new CertificateInfo.Row("Format", "CMS / PKCS#7 SignedData (version "
                + signedData.getVersion().getValue() + ")"));
        String contentType = signed.getSignedContentTypeOID();
        rows.add(new CertificateInfo.Row("Content type", AlgorithmNames.nameWithOid(contentType)));
        if (certificatesOnly) {
            rows.add(new CertificateInfo.Row("Signed content", embedded == null
                    ? "none (certificates-only bundle)" : "embedded, " + embedded.length + " bytes"));
        } else if (embedded != null) {
            rows.add(new CertificateInfo.Row("Signed content", "embedded (attached signature), " + embedded.length + " bytes"));
            rows.add(new CertificateInfo.Row("Content kind", contentKind(embedded)));
        } else if (options.detachedContent() != null) {
            rows.add(new CertificateInfo.Row("Signed content", "detached; checked against "
                    + options.detachedContentName() + " (" + options.detachedContent().length + " bytes)"));
        } else {
            rows.add(new CertificateInfo.Row("Signed content", "detached; the signed file was not provided"));
        }
        List<String> digestAlgorithms = new ArrayList<>();
        for (AlgorithmIdentifier algorithm : signed.getDigestAlgorithmIDs()) {
            digestAlgorithms.add(AlgorithmNames.name(algorithm));
        }
        rows.add(new CertificateInfo.Row("Digest algorithms", digestAlgorithms.isEmpty() ? "none" : String.join(", ", digestAlgorithms)));
        rows.add(new CertificateInfo.Row("Certificates", String.valueOf(certificates.getMatches(null).size())));
        rows.add(new CertificateInfo.Row("CRLs", String.valueOf(signed.getCRLs().getMatches(null).size())));
        rows.add(new CertificateInfo.Row("Signers", String.valueOf(signers.size())));
        if (!certificatesOnly) {
            rows.add(new CertificateInfo.Row("Profile", String.join(", ", levels)));
        }

        String title;
        String subtitle;
        InfoItem.Status status;
        if (certificatesOnly) {
            title = "PKCS#7 certificate bundle";
            int count = certificates.getMatches(null).size();
            subtitle = count + (count == 1 ? " certificate" : " certificates") + ", no signers";
            status = InfoItem.Status.NEUTRAL;
        } else {
            title = detached ? "Detached CMS signature" : "CMS signature with embedded content";
            String signerText = signers.size() + (signers.size() == 1 ? " signer" : " signers");
            if (failed > 0) {
                subtitle = signerText + " · " + failed + " not valid";
                status = InfoItem.Status.ERROR;
            } else if (partial > 0) {
                subtitle = signerText + " · content not checked (signed file not provided)";
                status = InfoItem.Status.WARNING;
            } else {
                subtitle = signerText + " · " + (valid == 1 ? "signature valid" : "all signatures valid");
                status = InfoItem.Status.OK;
            }
        }
        builder.addItem(containerPosition, new InfoItem(InfoItem.Kind.CONTAINER, title, subtitle, status, rows, -1,
                dump(contentInfo, false)));
    }

    private SignerResult readSigner(
            SignerInformation signer,
            int number,
            Store<X509CertificateHolder> certificates,
            DocumentBuilder builder,
            byte[] content,
            String contentName
    ) throws IOException {
        X509CertificateHolder signerCertificate = first(matches(certificates, signer.getSID()));
        int certificateIndex = signerCertificate == null ? -1 : builder.addCertificateOnce(signerCertificate, "CMS certificate set");
        List<CertificateInfo.Row> rows = new ArrayList<>();
        String signerName = signerCertificate == null ? describe(signer.getSID())
                : CertificateInfo.displayName(builder.certificates().get(certificateIndex).getCertificate());
        rows.add(new CertificateInfo.Row("Signer", signerName));
        rows.add(new CertificateInfo.Row("Signer identifier", describe(signer.getSID())));
        if (signerCertificate == null) {
            rows.add(new CertificateInfo.Row("Signer certificate", "not included in the signature"));
        }
        rows.add(new CertificateInfo.Row("Digest algorithm", AlgorithmNames.nameWithOid(signer.getDigestAlgOID())));
        rows.add(new CertificateInfo.Row("Signature algorithm", AlgorithmNames.nameWithOid(signer.getEncryptionAlgOID())));

        AttributeTable signedAttributes = signer.getSignedAttributes();
        AttributeTable unsignedAttributes = signer.getUnsignedAttributes();
        Date signingTime = null;
        Attribute signingTimeAttribute = attribute(signedAttributes, CMSAttributes.signingTime);
        if (signingTimeAttribute != null) {
            try {
                signingTime = Time.getInstance(signingTimeAttribute.getAttrValues().getObjectAt(0)).getDate();
                rows.add(new CertificateInfo.Row("Signing time (claimed)", CertificateInfo.UTC_DATE.format(signingTime.toInstant())));
            } catch (RuntimeException exception) {
                rows.add(new CertificateInfo.Row("Signing time (claimed)", "unreadable: " + exception.getMessage()));
            }
        }
        Attribute messageDigest = attribute(signedAttributes, CMSAttributes.messageDigest);
        if (messageDigest != null) {
            rows.add(new CertificateInfo.Row("Message digest", Hex.toHexString(ASN1OctetString.getInstance(
                    messageDigest.getAttrValues().getObjectAt(0)).getOctets()).toUpperCase()));
        }

        boolean signingCertificateReference = false;
        Attribute v2 = attribute(signedAttributes, PKCSObjectIdentifiers.id_aa_signingCertificateV2);
        Attribute v1 = attribute(signedAttributes, PKCSObjectIdentifiers.id_aa_signingCertificate);
        if (v2 != null || v1 != null) {
            signingCertificateReference = true;
            rows.add(new CertificateInfo.Row(v2 != null ? "Signing certificate (v2)" : "Signing certificate (v1)",
                    signingCertificateCheck(v2, v1, signerCertificate)));
        }
        Attribute policy = attribute(signedAttributes, new ASN1ObjectIdentifier(SIGNATURE_POLICY));
        if (policy != null) {
            rows.add(new CertificateInfo.Row("Signature policy", policyText(policy)));
        }
        if (signedAttributes == null) {
            rows.add(new CertificateInfo.Row("Signed attributes", "absent (the signature covers the content only)"));
        } else {
            rows.add(new CertificateInfo.Row("Signed attributes", attributeNames(signedAttributes)));
        }
        if (unsignedAttributes != null && unsignedAttributes.size() > 0) {
            rows.add(new CertificateInfo.Row("Unsigned attributes", attributeNames(unsignedAttributes)));
        }

        Verification verification = verify(signer, signerCertificate, content, contentName, rows);

        Date timeStamp = null;
        Attribute timeStamps = attribute(unsignedAttributes, new ASN1ObjectIdentifier(SIGNATURE_TIME_STAMP));
        if (timeStamps != null) {
            for (int index = 0; index < timeStamps.getAttrValues().size(); index++) {
                Date genTime = readTimeStamp(timeStamps.getAttrValues().getObjectAt(index), signer.getSignature(),
                        builder, rows, timeStamps.getAttrValues().size() > 1 ? " #" + (index + 1) : "");
                if (timeStamp == null) {
                    timeStamp = genTime;
                }
            }
        }

        if (signerCertificate != null) {
            Date checkTime = timeStamp != null ? timeStamp : signingTime;
            if (checkTime != null) {
                boolean inValidity = signerCertificate.isValidOn(checkTime);
                rows.add(new CertificateInfo.Row("Certificate at signing time", inValidity
                        ? "within validity period (" + (timeStamp != null ? "time-stamp" : "claimed signing time") + ")"
                        : "OUTSIDE validity period at " + CertificateInfo.UTC_DATE.format(checkTime.toInstant())));
                if (!inValidity && verification.status() == SignatureStatus.VALID) {
                    verification = new Verification(SignatureStatus.WARNING,
                            verification.summary() + "; but the signer certificate was not valid at signing time",
                            "valid, certificate outside validity at signing time");
                }
            }
        }

        int counterSignatures = signer.getCounterSignatures().size();
        if (counterSignatures > 0) {
            rows.add(new CertificateInfo.Row("Countersignatures", String.valueOf(counterSignatures)));
        }

        String level = cadesLevel(signingCertificateReference, policy != null, timeStamps != null, unsignedAttributes);
        rows.add(new CertificateInfo.Row("Profile", signingCertificateReference ? level + " (by attributes present)"
                : level + " (no signing-certificate attribute, so not CAdES)"));
        rows.add(2, new CertificateInfo.Row("Verification", verification.summary()));

        InfoItem.Status status = switch (verification.status()) {
            case VALID -> InfoItem.Status.OK;
            case PARTIAL, WARNING -> InfoItem.Status.WARNING;
            case INVALID, ERROR -> InfoItem.Status.ERROR;
        };
        String subtitle = verification.shortText()
                + (timeStamp != null ? " · time-stamped " + CertificateInfo.UTC_DATE.format(timeStamp.toInstant())
                : signingTime != null ? " · signed " + CertificateInfo.UTC_DATE.format(signingTime.toInstant()) : "")
                + " · " + level;
        builder.addItem(new InfoItem(InfoItem.Kind.SIGNER, "Signer " + number + ": " + signerName, subtitle, status,
                rows, certificateIndex, dump(signer.toASN1Structure(), true)));
        return new SignerResult(verification.status() == SignatureStatus.VALID ? SignatureStatus.VALID
                : verification.status() == SignatureStatus.PARTIAL ? SignatureStatus.PARTIAL
                : SignatureStatus.INVALID, level);
    }

    private Verification verify(
            SignerInformation signer,
            X509CertificateHolder certificate,
            byte[] content,
            String contentName,
            List<CertificateInfo.Row> rows
    ) {
        if (certificate == null) {
            return new Verification(SignatureStatus.ERROR,
                    "not verified: the signer certificate is not included", "not verified");
        }
        try {
            SignerInformationVerifier verifier = new JcaSimpleSignerInfoVerifierBuilder()
                    .setProvider(CryptoProviders.bouncyCastle())
                    .build(certificate);
            AlgorithmIdentifier digestAlgorithm = signer.getDigestAlgorithmID();
            AlgorithmIdentifier signatureAlgorithm = signer.toASN1Structure().getDigestEncryptionAlgorithm();
            ContentVerifier contentVerifier = verifier.getContentVerifier(signatureAlgorithm, digestAlgorithm);
            byte[] signedAttributes = signer.getEncodedSignedAttributes();

            if (signedAttributes == null) {
                if (content == null) {
                    return new Verification(SignatureStatus.PARTIAL,
                            "not verified: detached signature without signed attributes; provide the signed file",
                            "content not checked");
                }
                try (OutputStream output = contentVerifier.getOutputStream()) {
                    output.write(content);
                }
                return contentVerifier.verify(signer.getSignature())
                        ? new Verification(SignatureStatus.VALID, "valid (signature covers " + contentName + ")", "signature valid")
                        : new Verification(SignatureStatus.INVALID, "INVALID: the signature does not match " + contentName,
                        "signature invalid");
            }

            try (OutputStream output = contentVerifier.getOutputStream()) {
                output.write(signedAttributes);
            }
            boolean signatureValid = contentVerifier.verify(signer.getSignature());
            rows.add(new CertificateInfo.Row("Signature value", signatureValid
                    ? "valid (over signed attributes)" : "INVALID (does not verify with the signer public key)"));
            if (!signatureValid) {
                return new Verification(SignatureStatus.INVALID,
                        "INVALID: the signature value does not verify with the signer certificate", "signature invalid");
            }
            if (content == null) {
                return new Verification(SignatureStatus.PARTIAL,
                        "signature value valid; the signed file was not provided, so the content is not checked",
                        "content not checked");
            }
            DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder()
                    .setProvider(CryptoProviders.bouncyCastle()).build();
            DigestCalculator calculator = digests.get(digestAlgorithm);
            try (OutputStream output = calculator.getOutputStream()) {
                output.write(content);
            }
            Attribute digestAttribute = attribute(signer.getSignedAttributes(), CMSAttributes.messageDigest);
            byte[] expected = digestAttribute == null ? null
                    : ASN1OctetString.getInstance(digestAttribute.getAttrValues().getObjectAt(0)).getOctets();
            boolean digestMatches = expected != null && MessageDigest.isEqual(expected, calculator.getDigest());
            rows.add(new CertificateInfo.Row("Content digest", digestMatches
                    ? "matches " + contentName : "DIFFERS from " + contentName));
            return digestMatches
                    ? new Verification(SignatureStatus.VALID, "valid (signature and " + contentName + " digest)", "signature valid")
                    : new Verification(SignatureStatus.INVALID, "INVALID: " + contentName
                    + " does not match the signed message digest (modified or a different file)", "content mismatch");
        } catch (Exception exception) {
            return new Verification(SignatureStatus.ERROR, "not verified: " + PemDocumentParser.usefulMessage(exception),
                    "not verified");
        }
    }

    private Date readTimeStamp(
            ASN1Encodable value,
            byte[] signature,
            DocumentBuilder builder,
            List<CertificateInfo.Row> rows,
            String suffix
    ) {
        try {
            TimeStampToken token = new TimeStampToken(ContentInfo.getInstance(value));
            TimeStampTokenInfo info = token.getTimeStampInfo();
            rows.add(new CertificateInfo.Row("Time-stamp" + suffix, CertificateInfo.UTC_DATE.format(info.getGenTime().toInstant())
                    + (info.getTsa() == null ? "" : " by " + info.getTsa().getName())));

            DigestCalculator calculator = new JcaDigestCalculatorProviderBuilder()
                    .setProvider(CryptoProviders.bouncyCastle()).build().get(info.getHashAlgorithm());
            try (OutputStream output = calculator.getOutputStream()) {
                output.write(signature);
            }
            boolean imprintMatches = MessageDigest.isEqual(calculator.getDigest(), info.getMessageImprintDigest());
            rows.add(new CertificateInfo.Row("Time-stamp imprint" + suffix, (imprintMatches ? "matches the signature value"
                    : "DOES NOT match the signature value") + " (" + AlgorithmNames.name(info.getHashAlgorithm()) + ")"));

            X509CertificateHolder tsaCertificate = first(matches(token.getCertificates(), token.getSID()));
            for (X509CertificateHolder holder : matches(token.getCertificates(), null)) {
                builder.addCertificateOnce(holder, "time-stamp token");
            }
            String tokenSignature;
            if (tsaCertificate == null) {
                tokenSignature = "not verified (TSA certificate not included)";
            } else {
                try {
                    token.validate(new JcaSimpleSignerInfoVerifierBuilder()
                            .setProvider(CryptoProviders.bouncyCastle()).build(tsaCertificate));
                    tokenSignature = "valid, signed by " + CertificateInfo.displayName(DocumentBuilder.toCertificate(tsaCertificate));
                } catch (Exception exception) {
                    tokenSignature = "INVALID: " + PemDocumentParser.usefulMessage(exception);
                }
            }
            rows.add(new CertificateInfo.Row("Time-stamp signature" + suffix, tokenSignature));
            rows.add(new CertificateInfo.Row("Time-stamp policy" + suffix, info.getPolicy().getId()
                    + " · serial " + info.getSerialNumber().toString(16).toUpperCase()));
            return info.getGenTime();
        } catch (Exception exception) {
            rows.add(new CertificateInfo.Row("Time-stamp" + suffix, "unreadable: " + PemDocumentParser.usefulMessage(exception)));
            return null;
        }
    }

    private void readEnveloped(ContentInfo contentInfo, DocumentBuilder builder) throws IOException {
        CMSEnvelopedData enveloped;
        try {
            enveloped = new CMSEnvelopedData(contentInfo);
        } catch (CMSException | RuntimeException exception) {
            throw new IOException("Invalid CMS EnvelopedData: " + PemDocumentParser.usefulMessage(exception), exception);
        }
        if (enveloped.getOriginatorInfo() != null) {
            for (X509CertificateHolder holder : matches(enveloped.getOriginatorInfo().getCertificates(), null)) {
                builder.addCertificateOnce(holder, "CMS originator info");
            }
        }
        List<CertificateInfo.Row> rows = new ArrayList<>();
        rows.add(new CertificateInfo.Row("Format", "CMS / PKCS#7 EnvelopedData (encrypted)"));
        rows.add(new CertificateInfo.Row("Content encryption", AlgorithmNames.nameWithOid(enveloped.getEncryptionAlgOID())));
        Collection<RecipientInformation> recipients = enveloped.getRecipientInfos().getRecipients();
        int number = 0;
        for (RecipientInformation recipient : recipients) {
            number++;
            rows.add(new CertificateInfo.Row("Recipient " + number, describe(recipient.getRID())
                    + " · key encryption " + AlgorithmNames.name(recipient.getKeyEncryptionAlgOID())));
        }
        rows.add(new CertificateInfo.Row("Decryption", "not performed: the recipient's private key is required"));
        builder.addItem(new InfoItem(InfoItem.Kind.CONTAINER, "Encrypted CMS message",
                recipients.size() + (recipients.size() == 1 ? " recipient" : " recipients") + " · "
                        + AlgorithmNames.name(enveloped.getEncryptionAlgOID()),
                InfoItem.Status.NEUTRAL, rows, -1, dump(contentInfo, false)));
    }

    private static String signingCertificateCheck(Attribute v2, Attribute v1, X509CertificateHolder certificate) {
        try {
            byte[] expected;
            AlgorithmIdentifier algorithm;
            if (v2 != null) {
                ESSCertIDv2[] ids = SigningCertificateV2.getInstance(v2.getAttrValues().getObjectAt(0)).getCerts();
                if (ids.length == 0) {
                    return "present, empty";
                }
                expected = ids[0].getCertHash();
                algorithm = ids[0].getHashAlgorithm();
            } else {
                ESSCertID[] ids = SigningCertificate.getInstance(v1.getAttrValues().getObjectAt(0)).getCerts();
                if (ids.length == 0) {
                    return "present, empty";
                }
                expected = ids[0].getCertHash();
                algorithm = new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1);
            }
            if (algorithm == null) {
                algorithm = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
            }
            if (certificate == null) {
                return "references a certificate that is not included (" + AlgorithmNames.name(algorithm) + ")";
            }
            DigestCalculator calculator = new JcaDigestCalculatorProviderBuilder()
                    .setProvider(CryptoProviders.bouncyCastle()).build().get(algorithm);
            try (OutputStream output = calculator.getOutputStream()) {
                output.write(certificate.getEncoded());
            }
            return MessageDigest.isEqual(expected, calculator.getDigest())
                    ? "matches the signer certificate (" + AlgorithmNames.name(algorithm) + ")"
                    : "DOES NOT match the signer certificate (" + AlgorithmNames.name(algorithm) + ")";
        } catch (Exception exception) {
            return "unreadable: " + PemDocumentParser.usefulMessage(exception);
        }
    }

    private static String policyText(Attribute policy) {
        try {
            ASN1Encodable value = policy.getAttrValues().getObjectAt(0);
            ASN1Primitive primitive = value.toASN1Primitive();
            if (primitive instanceof org.bouncycastle.asn1.ASN1Sequence sequence && sequence.size() > 0
                    && sequence.getObjectAt(0) instanceof ASN1ObjectIdentifier oid) {
                return oid.getId();
            }
            return "implied";
        } catch (RuntimeException exception) {
            return "present";
        }
    }

    /**
     * Best-effort CAdES level from the attributes present (ETSI EN 319 122 / TS 101 733). This
     * describes the structure; it does not validate the long-term evidence.
     */
    private static String cadesLevel(boolean signingCertificate, boolean policy, boolean timeStamp, AttributeTable unsigned) {
        if (!signingCertificate) {
            return timeStamp ? "CMS + time-stamp" : "plain CMS";
        }
        boolean archive = has(unsigned, ARCHIVE_TIME_STAMP_V2) || has(unsigned, ARCHIVE_TIME_STAMP_V3);
        boolean values = has(unsigned, CERTIFICATE_VALUES) && has(unsigned, REVOCATION_VALUES);
        boolean extended = has(unsigned, ESC_TIME_STAMP) || has(unsigned, CERT_CRL_TIME_STAMP);
        boolean complete = has(unsigned, COMPLETE_CERTIFICATE_REFS) && has(unsigned, COMPLETE_REVOCATION_REFS);
        String base = policy ? "CAdES-EPES" : "CAdES-BES";
        if (archive) {
            return "CAdES-A";
        }
        if (extended && values) {
            return "CAdES-X Long";
        }
        if (extended) {
            return "CAdES-X";
        }
        if (values && timeStamp) {
            return "CAdES-XL (certificate and revocation values)";
        }
        if (complete) {
            return "CAdES-C";
        }
        if (timeStamp) {
            return "CAdES-T";
        }
        return base;
    }

    private static boolean has(AttributeTable table, String oid) {
        return attribute(table, new ASN1ObjectIdentifier(oid)) != null;
    }

    private static Attribute attribute(AttributeTable table, ASN1ObjectIdentifier oid) {
        return table == null ? null : table.get(oid);
    }

    private static String attributeNames(AttributeTable table) {
        List<String> names = new ArrayList<>();
        for (Attribute attribute : attributes(table)) {
            String oid = attribute.getAttrType().getId();
            names.add(ATTRIBUTE_NAMES.getOrDefault(oid, oid));
        }
        return names.isEmpty() ? "none" : String.join(", ", names);
    }

    private static Attribute[] attributes(AttributeTable table) {
        var vector = table.toASN1EncodableVector();
        Attribute[] result = new Attribute[vector.size()];
        for (int index = 0; index < vector.size(); index++) {
            result[index] = Attribute.getInstance(vector.get(index));
        }
        return result;
    }

    private static String describe(SignerId id) {
        if (id.getIssuer() != null && id.getSerialNumber() != null) {
            return issuerSerial(id.getIssuer(), id.getSerialNumber());
        }
        if (id.getSubjectKeyIdentifier() != null) {
            return "subject key ID " + Hex.toHexString(id.getSubjectKeyIdentifier()).toUpperCase();
        }
        return "unknown";
    }

    private static String describe(RecipientId id) {
        if (id instanceof KeyTransRecipientId keyTrans) {
            return keyTrans.getIssuer() != null
                    ? issuerSerial(keyTrans.getIssuer(), keyTrans.getSerialNumber())
                    : "subject key ID " + Hex.toHexString(keyTrans.getSubjectKeyIdentifier()).toUpperCase();
        }
        if (id instanceof KeyAgreeRecipientId keyAgree) {
            return "key agreement · " + (keyAgree.getIssuer() != null
                    ? issuerSerial(keyAgree.getIssuer(), keyAgree.getSerialNumber())
                    : "subject key ID " + Hex.toHexString(keyAgree.getSubjectKeyIdentifier()).toUpperCase());
        }
        if (id instanceof KEKRecipientId kek) {
            return "pre-shared key " + Hex.toHexString(kek.getKeyIdentifier()).toUpperCase();
        }
        if (id instanceof PasswordRecipientId) {
            return "password";
        }
        return id.getClass().getSimpleName();
    }

    private static String issuerSerial(X500Name issuer, BigInteger serial) {
        return "issuer " + issuer + ", serial " + serial.toString(16).toUpperCase();
    }

    private static byte[] contentBytes(CMSTypedData content) throws IOException {
        if (content == null) {
            return null;
        }
        Object value = content.getContent();
        if (value instanceof byte[] bytes) {
            return bytes;
        }
        if (value instanceof ASN1Encodable encodable) {
            return encodable.toASN1Primitive().getEncoded();
        }
        if (value == null) {
            return null;
        }
        java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
        try {
            content.write(output);
        } catch (CMSException exception) {
            throw new IOException(exception);
        }
        return output.toByteArray();
    }

    static String contentKind(byte[] content) {
        if (content.length == 0) {
            return "empty";
        }
        if (startsWith(content, "%PDF")) {
            return "PDF document";
        }
        if (startsWith(content, "PK\u0003\u0004")) {
            return "ZIP archive (or DOCX/XLSX/ODF)";
        }
        if (content.length > 8 && (content[0] & 0xFF) == 0xD0 && (content[1] & 0xFF) == 0xCF) {
            return "Microsoft Office binary document";
        }
        String start = new String(content, 0, Math.min(content.length, 512), StandardCharsets.UTF_8).stripLeading();
        if (start.startsWith("﻿")) {
            start = start.substring(1).stripLeading();
        }
        if (start.startsWith("<?xml") || start.startsWith("<")) {
            return "XML / markup text";
        }
        if (start.startsWith("{") || start.startsWith("[")) {
            return "JSON or other text";
        }
        int printable = 0;
        int limit = Math.min(content.length, 512);
        for (int index = 0; index < limit; index++) {
            int value = content[index] & 0xFF;
            if (value >= 0x20 || value == '\n' || value == '\r' || value == '\t' || value >= 0x80) {
                printable++;
            }
        }
        return printable == limit ? "text" : "binary data";
    }

    private static boolean startsWith(byte[] content, String prefix) {
        byte[] bytes = prefix.getBytes(StandardCharsets.ISO_8859_1);
        if (content.length < bytes.length) {
            return false;
        }
        for (int index = 0; index < bytes.length; index++) {
            if (content[index] != bytes[index]) {
                return false;
            }
        }
        return true;
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Collection<X509CertificateHolder> matches(Store store, Selector selector) {
        return (Collection<X509CertificateHolder>) store.getMatches(selector);
    }

    private static <T> T first(Collection<T> values) {
        return values.isEmpty() ? null : values.iterator().next();
    }

    private static String dump(ASN1Encodable value, boolean verbose) {
        try {
            return ASN1Dump.dumpAsString(value, verbose);
        } catch (RuntimeException exception) {
            return "Unable to dump ASN.1: " + exception.getMessage();
        }
    }

    private enum SignatureStatus {
        VALID,
        PARTIAL,
        WARNING,
        INVALID,
        ERROR
    }

    private record Verification(SignatureStatus status, String summary, String shortText) {
    }

    private record SignerResult(SignatureStatus verification, String level) {
    }
}
