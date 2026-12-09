package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.util.ASN1Dump;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.util.encoders.Hex;

import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.StringJoiner;

public final class CertificateInfo {
    public static final DateTimeFormatter UTC_DATE = DateTimeFormatter
            .ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'")
            .withZone(ZoneOffset.UTC);

    private static final Map<String, String> EXTENSION_NAMES = extensionNames();
    private static final Map<String, String> KEY_PURPOSE_NAMES = keyPurposeNames();

    private CertificateInfo() {
    }

    public static String displayName(X509Certificate certificate) {
        String commonName = commonName(certificate.getSubjectX500Principal());
        if (!commonName.equals(certificate.getSubjectX500Principal().getName())) {
            return commonName;
        }
        for (String san : subjectAlternativeNames(certificate)) {
            if (san.startsWith("DNS: ") || san.startsWith("IP: ")) {
                return san.substring(san.indexOf(':') + 2);
            }
        }
        return commonName;
    }

    public static String commonName(X500Principal principal) {
        try {
            X500Name name = new X500Name(principal.getName(X500Principal.RFC2253));
            if (name.getRDNs(BCStyle.CN).length > 0) {
                return IETFUtils.valueToString(name.getRDNs(BCStyle.CN)[0].getFirst().getValue());
            }
        } catch (RuntimeException ignored) {
            // Fall back to the complete distinguished name.
        }
        return principal.getName();
    }

    public static TemporalStatus temporalStatus(X509Certificate certificate, Instant now) {
        if (now.isBefore(certificate.getNotBefore().toInstant())) {
            return TemporalStatus.NOT_YET_VALID;
        }
        if (now.isAfter(certificate.getNotAfter().toInstant())) {
            return TemporalStatus.EXPIRED;
        }
        return TemporalStatus.VALID;
    }

    public static long daysLeft(X509Certificate certificate, Instant now) {
        return ChronoUnit.DAYS.between(now, certificate.getNotAfter().toInstant());
    }

    public static int percentUsed(X509Certificate certificate, Instant now) {
        long start = certificate.getNotBefore().getTime();
        long end = certificate.getNotAfter().getTime();
        if (end <= start) {
            return 100;
        }
        double fraction = (double) (now.toEpochMilli() - start) / (double) (end - start);
        return (int) Math.round(Math.max(0.0, Math.min(1.0, fraction)) * 100.0);
    }

    public static String validityLine(X509Certificate certificate, Instant now) {
        TemporalStatus status = temporalStatus(certificate, now);
        long days = daysLeft(certificate, now);
        String daysText = switch (status) {
            case VALID -> days + " days left";
            case EXPIRED -> Math.abs(days) + " days expired";
            case NOT_YET_VALID -> "not yet valid";
        };
        return DateTimeFormatter.ISO_LOCAL_DATE.withZone(ZoneOffset.UTC).format(certificate.getNotAfter().toInstant())
                + " · " + daysText + " · " + percentUsed(certificate, now) + "% used · "
                + status.displayName;
    }

    public static String publicKeyDescription(PublicKey publicKey) {
        int size = PemDocumentParser.keySize(publicKey);
        return PemDocumentParser.publicKeyAlgorithm(publicKey) + (size > 0 ? " " + size : "");
    }

    public static List<String> subjectAlternativeNames(X509Certificate certificate) {
        try {
            Collection<List<?>> names = certificate.getSubjectAlternativeNames();
            if (names == null) {
                return List.of();
            }
            List<String> result = new ArrayList<>();
            for (List<?> entry : names) {
                if (entry.size() < 2) {
                    continue;
                }
                int type = (Integer) entry.get(0);
                String value = String.valueOf(entry.get(1));
                result.add(switch (type) {
                    case 0 -> "Other name: " + value;
                    case 1 -> "Email: " + value;
                    case 2 -> "DNS: " + value;
                    case 3 -> "X400: " + value;
                    case 4 -> "Directory: " + value;
                    case 5 -> "EDI: " + value;
                    case 6 -> "URI: " + value;
                    case 7 -> "IP: " + value;
                    case 8 -> "Registered ID: " + value;
                    default -> "SAN " + type + ": " + value;
                });
            }
            return result;
        } catch (CertificateParsingException exception) {
            return List.of("SAN parsing failed: " + exception.getMessage());
        }
    }

    /**
     * Returns DNS identities in certificate order, without duplicates that differ only by case.
     * Common Name is a legacy fallback only when the SAN extension is entirely absent.
     */
    public static List<DomainName> domainNames(X509Certificate certificate) {
        List<DomainName> result = new ArrayList<>();
        Set<String> seen = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (String san : subjectAlternativeNames(certificate)) {
            if (!san.startsWith("DNS: ")) {
                continue;
            }
            String name = san.substring("DNS: ".length()).trim();
            if (name.isEmpty() || !seen.add(name)) {
                continue;
            }
            boolean wildcard = name.startsWith("*.");
            result.add(new DomainName(name, "SAN (dNSName)", wildcard
                    ? "One subdomain level; not the base domain"
                    : "Exact DNS name"));
        }

        boolean hasSanExtension = certificate.getExtensionValue(Extension.subjectAlternativeName.getId()) != null;
        if (result.isEmpty() && !hasSanExtension) {
            String commonName = commonName(certificate.getSubjectX500Principal()).trim();
            if (looksLikeDnsName(commonName)) {
                result.add(new DomainName(commonName, "Common Name (legacy)",
                        "Fallback only; modern hostname verification uses SAN"));
            }
        }
        return result;
    }

    private static boolean looksLikeDnsName(String value) {
        String name = value.startsWith("*.") ? value.substring(2) : value;
        return name.contains(".")
                && !name.contains(" ")
                && !name.contains("=")
                && !name.contains(",")
                && !name.chars().allMatch(character -> Character.isDigit(character) || character == '.');
    }

    public static List<Row> details(AnalyzedCertificate entry, ChainAnalysis analysis, Instant now) {
        return details(entry, analysis, now, null);
    }

    public static List<Row> details(
            AnalyzedCertificate entry,
            ChainAnalysis analysis,
            Instant now,
            TrustValidationReport trustReport
    ) {
        X509Certificate certificate = entry.getCertificate();
        List<Row> rows = new ArrayList<>();
        rows.add(new Row("Subject", certificate.getSubjectX500Principal().getName(X500Principal.RFC2253)));
        rows.add(new Row("Issuer", certificate.getIssuerX500Principal().getName(X500Principal.RFC2253)));
        rows.add(new Row("Serial number", serialNumber(certificate.getSerialNumber())));
        rows.add(new Row("Valid from", UTC_DATE.format(certificate.getNotBefore().toInstant())));
        rows.add(new Row("Valid until", UTC_DATE.format(certificate.getNotAfter().toInstant())));
        rows.add(new Row("Validity", validityLine(certificate, now)));
        for (String san : subjectAlternativeNames(certificate)) {
            int separator = san.indexOf(':');
            rows.add(new Row(separator > 0 ? "SAN (" + san.substring(0, separator) + ")" : "SAN",
                    separator > 0 ? san.substring(separator + 2) : san));
        }
        rows.add(new Row("Public key", publicKeyDescription(certificate.getPublicKey())));
        rows.add(new Row("Signature algorithm", signatureAlgorithmName(certificate)
                + " (" + certificate.getSigAlgOID() + ")"));
        rows.add(new Row("Version", String.valueOf(certificate.getVersion())));
        rows.add(new Row("SHA-1 fingerprint", fingerprint(certificate, "SHA-1")));
        rows.add(new Row("SHA-256 fingerprint", fingerprint(certificate, "SHA-256")));
        rows.add(new Row("SPKI SHA-256", digest(certificate.getPublicKey().getEncoded(), "SHA-256", false)));
        rows.add(new Row("Certificate authority", certificate.getBasicConstraints() >= 0
                ? "yes (path length " + certificate.getBasicConstraints() + ")"
                : "no"));
        rows.add(new Row("Signature check", switch (entry.getSignatureStatus()) {
            case VALID -> entry.isSelfSigned() ? "valid (self-signed)" : "valid";
            case INVALID -> "invalid";
            case NOT_VERIFIED -> "not verified";
        }));
        rows.add(new Row("Chain", chainText(entry, analysis)));
        rows.add(new Row("Bundle chain", analysis.isChainComplete(entry) ? "complete and internally valid" : "incomplete or invalid"));
        TrustValidationResult trustResult = trustReport == null ? null : trustReport.forCertificate(entry.getIndex());
        if (trustResult == null) {
            rows.add(new Row("External trust", "not evaluated"));
        } else {
            rows.add(new Row("External trust", trustResult.status().getDisplayName() + " · " + trustResult.summary()));
            rows.add(new Row("Trust store", trustReport.storeDescription()));
            if (!trustResult.path().isEmpty()) {
                rows.add(new Row("Trusted path", trustResult.pathText()));
            }
            rows.add(new Row("Revocation / hostname", "not checked"));
        }
        for (String issue : entry.getIssues()) {
            rows.add(new Row("Issue", issue));
        }
        return rows;
    }

    public static String chainText(AnalyzedCertificate entry, ChainAnalysis analysis) {
        StringJoiner joiner = new StringJoiner(" → ");
        List<AnalyzedCertificate> chain = analysis.getChain(entry);
        for (AnalyzedCertificate chainEntry : chain) {
            joiner.add(displayName(chainEntry.getCertificate()));
        }
        if (!chain.isEmpty() && chain.get(chain.size() - 1).isMissingIssuer()) {
            joiner.add("issuer not found");
        }
        return joiner.toString();
    }

    public static List<ExtensionInfo> extensions(X509Certificate certificate) {
        Set<String> oids = new TreeSet<>();
        if (certificate.getCriticalExtensionOIDs() != null) {
            oids.addAll(certificate.getCriticalExtensionOIDs());
        }
        if (certificate.getNonCriticalExtensionOIDs() != null) {
            oids.addAll(certificate.getNonCriticalExtensionOIDs());
        }
        List<ExtensionInfo> result = new ArrayList<>();
        for (String oid : oids) {
            boolean critical = certificate.getCriticalExtensionOIDs() != null
                    && certificate.getCriticalExtensionOIDs().contains(oid);
            String dump;
            String summary;
            try {
                ASN1OctetString outer = ASN1OctetString.getInstance(certificate.getExtensionValue(oid));
                byte[] encodedValue = outer.getOctets();
                ASN1Primitive value = ASN1Primitive.fromByteArray(encodedValue);
                dump = ASN1Dump.dumpAsString(value, true);
                summary = decodeExtension(oid, value, encodedValue);
            } catch (Exception exception) {
                dump = "Unable to decode extension: " + exception.getMessage();
                summary = dump;
            }
            result.add(new ExtensionInfo(oid, EXTENSION_NAMES.getOrDefault(oid, "X.509 extension"),
                    critical, singleLine(summary), dump));
        }
        return result;
    }

    public static String asn1Dump(X509Certificate certificate) {
        try {
            return ASN1Dump.dumpAsString(ASN1Primitive.fromByteArray(certificate.getEncoded()), true);
        } catch (Exception exception) {
            return "Unable to decode certificate ASN.1: " + exception.getMessage();
        }
    }

    private static String signatureAlgorithmName(X509Certificate certificate) {
        return switch (certificate.getSigAlgOID()) {
            case "1.2.643.2.2.3" -> "GOST R 34.11-94 with GOST R 34.10-2001";
            case "1.2.643.2.2.4" -> "GOST R 34.11-94 with GOST R 34.10-94";
            case "1.2.643.7.1.1.3.2" -> "GOST R 34.11-2012-256 with GOST R 34.10-2012-256";
            case "1.2.643.7.1.1.3.3" -> "GOST R 34.11-2012-512 with GOST R 34.10-2012-512";
            default -> certificate.getSigAlgName();
        };
    }

    private static String decodeExtension(String oid, ASN1Primitive value, byte[] encodedValue) {
        if (oid.equals("1.2.643.100.111") || oid.equals("1.2.643.100.112")) {
            return ((ASN1String) value).getString();
        }
        if (Extension.subjectAlternativeName.getId().equals(oid)
                || Extension.issuerAlternativeName.getId().equals(oid)) {
            return GeneralNames.getInstance(value).toString();
        }
        if (Extension.basicConstraints.getId().equals(oid)) {
            BasicConstraints constraints = BasicConstraints.getInstance(value);
            return "CA=" + constraints.isCA() + ", pathLength="
                    + (constraints.getPathLenConstraint() == null ? "unlimited" : constraints.getPathLenConstraint());
        }
        if (Extension.keyUsage.getId().equals(oid)) {
            KeyUsage usage = KeyUsage.getInstance(value);
            List<String> names = new ArrayList<>();
            addKeyUsage(names, usage, KeyUsage.digitalSignature, "digitalSignature");
            addKeyUsage(names, usage, KeyUsage.nonRepudiation, "nonRepudiation");
            addKeyUsage(names, usage, KeyUsage.keyEncipherment, "keyEncipherment");
            addKeyUsage(names, usage, KeyUsage.dataEncipherment, "dataEncipherment");
            addKeyUsage(names, usage, KeyUsage.keyAgreement, "keyAgreement");
            addKeyUsage(names, usage, KeyUsage.keyCertSign, "keyCertSign");
            addKeyUsage(names, usage, KeyUsage.cRLSign, "cRLSign");
            addKeyUsage(names, usage, KeyUsage.encipherOnly, "encipherOnly");
            addKeyUsage(names, usage, KeyUsage.decipherOnly, "decipherOnly");
            return String.join(", ", names);
        }
        if (Extension.extendedKeyUsage.getId().equals(oid)) {
            ExtendedKeyUsage usage = ExtendedKeyUsage.getInstance(value);
            List<String> names = new ArrayList<>();
            for (KeyPurposeId usageOid : usage.getUsages()) {
                names.add(KEY_PURPOSE_NAMES.getOrDefault(usageOid.getId(), usageOid.getId()));
            }
            return String.join(", ", names);
        }
        if (Extension.subjectKeyIdentifier.getId().equals(oid)) {
            return Hex.toHexString(SubjectKeyIdentifier.getInstance(value).getKeyIdentifier()).toUpperCase();
        }
        if (Extension.authorityKeyIdentifier.getId().equals(oid)) {
            byte[] identifier = AuthorityKeyIdentifier.getInstance(value).getKeyIdentifierOctets();
            return identifier == null ? value.toString() : Hex.toHexString(identifier).toUpperCase();
        }
        if (Extension.cRLDistributionPoints.getId().equals(oid)) {
            return CRLDistPoint.getInstance(value).toString();
        }
        if (Extension.certificatePolicies.getId().equals(oid)) {
            return CertificatePolicies.getInstance(value).toString();
        }
        if (Extension.authorityInfoAccess.getId().equals(oid)) {
            return AuthorityInformationAccess.getInstance(value).toString();
        }
        if (Extension.subjectInfoAccess.getId().equals(oid)) {
            return AuthorityInformationAccess.getInstance(value).toString();
        }
        return Hex.toHexString(encodedValue).toUpperCase();
    }

    private static void addKeyUsage(List<String> names, KeyUsage usage, int bit, String name) {
        if (usage.hasUsages(bit)) {
            names.add(name);
        }
    }

    private static String serialNumber(BigInteger serial) {
        String hex = serial.toString(16).toUpperCase();
        if (hex.length() % 2 != 0) {
            hex = "0" + hex;
        }
        StringBuilder grouped = new StringBuilder();
        for (int index = 0; index < hex.length(); index++) {
            if (index > 0 && index % 2 == 0) {
                grouped.append(':');
            }
            grouped.append(hex.charAt(index));
        }
        return grouped + " (decimal " + serial + ")";
    }

    private static String fingerprint(X509Certificate certificate, String algorithm) {
        try {
            return digest(certificate.getEncoded(), algorithm, true);
        } catch (CertificateEncodingException exception) {
            return "Unavailable: " + exception.getMessage();
        }
    }

    private static String digest(byte[] bytes, String algorithm, boolean colonSeparated) {
        try {
            String hex = Hex.toHexString(MessageDigest.getInstance(algorithm).digest(bytes)).toUpperCase();
            if (!colonSeparated) {
                return hex;
            }
            StringBuilder result = new StringBuilder();
            for (int index = 0; index < hex.length(); index++) {
                if (index > 0 && index % 2 == 0) {
                    result.append(':');
                }
                result.append(hex.charAt(index));
            }
            return result.toString();
        } catch (Exception exception) {
            return "Unavailable: " + exception.getMessage();
        }
    }

    private static String singleLine(String value) {
        String line = value.replaceAll("\\s+", " ").trim();
        return line.length() > 240 ? line.substring(0, 237) + "..." : line;
    }

    private static Map<String, String> extensionNames() {
        Map<String, String> names = new LinkedHashMap<>();
        names.put(Extension.subjectDirectoryAttributes.getId(), "Subject directory attributes");
        names.put(Extension.subjectKeyIdentifier.getId(), "Subject key identifier");
        names.put(Extension.keyUsage.getId(), "Key usage");
        names.put(Extension.privateKeyUsagePeriod.getId(), "Private key usage period");
        names.put(Extension.subjectAlternativeName.getId(), "Subject alternative name");
        names.put(Extension.issuerAlternativeName.getId(), "Issuer alternative name");
        names.put(Extension.basicConstraints.getId(), "Basic constraints");
        names.put(Extension.cRLNumber.getId(), "CRL number");
        names.put(Extension.reasonCode.getId(), "CRL reason code");
        names.put(Extension.instructionCode.getId(), "Instruction code");
        names.put(Extension.invalidityDate.getId(), "Invalidity date");
        names.put(Extension.deltaCRLIndicator.getId(), "Delta CRL indicator");
        names.put(Extension.issuingDistributionPoint.getId(), "Issuing distribution point");
        names.put(Extension.certificateIssuer.getId(), "Certificate issuer");
        names.put(Extension.nameConstraints.getId(), "Name constraints");
        names.put(Extension.cRLDistributionPoints.getId(), "CRL distribution points");
        names.put(Extension.certificatePolicies.getId(), "Certificate policies");
        names.put(Extension.policyMappings.getId(), "Policy mappings");
        names.put(Extension.authorityKeyIdentifier.getId(), "Authority key identifier");
        names.put(Extension.policyConstraints.getId(), "Policy constraints");
        names.put(Extension.extendedKeyUsage.getId(), "Extended key usage");
        names.put(Extension.freshestCRL.getId(), "Freshest CRL");
        names.put(Extension.inhibitAnyPolicy.getId(), "Inhibit anyPolicy");
        names.put(Extension.authorityInfoAccess.getId(), "Authority information access");
        names.put(Extension.subjectInfoAccess.getId(), "Subject information access");
        names.put("1.2.643.100.111", "Subject signature tool");
        names.put("1.2.643.100.112", "Issuer signature tool");
        return Collections.unmodifiableMap(names);
    }

    private static Map<String, String> keyPurposeNames() {
        Map<String, String> names = new LinkedHashMap<>();
        names.put(KeyPurposeId.anyExtendedKeyUsage.getId(), "anyExtendedKeyUsage");
        names.put(KeyPurposeId.id_kp_serverAuth.getId(), "serverAuth");
        names.put(KeyPurposeId.id_kp_clientAuth.getId(), "clientAuth");
        names.put(KeyPurposeId.id_kp_codeSigning.getId(), "codeSigning");
        names.put(KeyPurposeId.id_kp_emailProtection.getId(), "emailProtection");
        names.put(KeyPurposeId.id_kp_timeStamping.getId(), "timeStamping");
        names.put(KeyPurposeId.id_kp_OCSPSigning.getId(), "OCSPSigning");
        return Collections.unmodifiableMap(names);
    }

    public record DomainName(String name, String source, String coverage) {
    }

    public record Row(String field, String value) {
    }

    public enum TemporalStatus {
        VALID("valid"),
        EXPIRED("expired"),
        NOT_YET_VALID("not yet valid");

        private final String displayName;

        TemporalStatus(String displayName) {
            this.displayName = displayName;
        }

        public String getDisplayName() {
            return displayName;
        }
    }
}
