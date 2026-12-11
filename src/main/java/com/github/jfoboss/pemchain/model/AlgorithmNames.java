package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCS12PBEParams;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;

import java.util.Map;

/** Readable names for the algorithm identifiers that appear in certificates, CMS and PKCS#12. */
final class AlgorithmNames {
    private static final DefaultAlgorithmNameFinder FINDER = new DefaultAlgorithmNameFinder();

    private static final Map<String, String> NAMES = Map.ofEntries(
            Map.entry("1.2.840.113549.2.5", "MD5"),
            Map.entry("1.3.14.3.2.26", "SHA-1"),
            Map.entry("2.16.840.1.101.3.4.2.4", "SHA-224"),
            Map.entry("2.16.840.1.101.3.4.2.1", "SHA-256"),
            Map.entry("2.16.840.1.101.3.4.2.2", "SHA-384"),
            Map.entry("2.16.840.1.101.3.4.2.3", "SHA-512"),
            Map.entry("2.16.840.1.101.3.4.2.8", "SHA3-256"),
            Map.entry("2.16.840.1.101.3.4.2.10", "SHA3-512"),
            Map.entry("1.2.643.2.2.9", "GOST R 34.11-94"),
            Map.entry("1.2.643.7.1.1.2.2", "GOST R 34.11-2012-256 (Streebog)"),
            Map.entry("1.2.643.7.1.1.2.3", "GOST R 34.11-2012-512 (Streebog)"),
            Map.entry("1.2.840.113549.1.1.1", "RSA"),
            Map.entry("1.2.840.113549.1.1.10", "RSASSA-PSS"),
            Map.entry("1.2.840.10045.2.1", "EC"),
            Map.entry("1.3.101.112", "Ed25519"),
            Map.entry("1.3.101.113", "Ed448"),
            Map.entry("1.2.643.2.2.19", "GOST R 34.10-2001"),
            Map.entry("1.2.643.7.1.1.1.1", "GOST R 34.10-2012-256"),
            Map.entry("1.2.643.7.1.1.1.2", "GOST R 34.10-2012-512"),
            Map.entry("1.2.643.2.2.3", "GOST R 34.11-94 with GOST R 34.10-2001"),
            Map.entry("1.2.643.7.1.1.3.2", "GOST R 34.11-2012-256 with GOST R 34.10-2012-256"),
            Map.entry("1.2.643.7.1.1.3.3", "GOST R 34.11-2012-512 with GOST R 34.10-2012-512"),
            Map.entry("1.2.840.113549.1.12.1.1", "PBE-SHA1-RC4-128 (weak)"),
            Map.entry("1.2.840.113549.1.12.1.2", "PBE-SHA1-RC4-40 (weak)"),
            Map.entry("1.2.840.113549.1.12.1.3", "PBE-SHA1-3DES (legacy)"),
            Map.entry("1.2.840.113549.1.12.1.4", "PBE-SHA1-2DES (legacy)"),
            Map.entry("1.2.840.113549.1.12.1.5", "PBE-SHA1-RC2-128 (weak)"),
            Map.entry("1.2.840.113549.1.12.1.6", "PBE-SHA1-RC2-40 (weak)"),
            Map.entry("2.16.840.1.101.3.4.1.2", "AES-128-CBC"),
            Map.entry("2.16.840.1.101.3.4.1.22", "AES-192-CBC"),
            Map.entry("2.16.840.1.101.3.4.1.42", "AES-256-CBC"),
            Map.entry("2.16.840.1.101.3.4.1.6", "AES-128-GCM"),
            Map.entry("2.16.840.1.101.3.4.1.46", "AES-256-GCM"),
            Map.entry("1.2.840.113549.3.7", "3DES-CBC"),
            Map.entry("1.2.840.113549.3.2", "RC2-CBC"),
            Map.entry("1.2.643.2.2.21", "GOST 28147-89"),
            Map.entry("1.2.643.7.1.1.5.1.1", "Magma CTR-ACPKM"),
            Map.entry("1.2.643.7.1.1.5.2.1", "Kuznyechik CTR-ACPKM"),
            Map.entry("1.2.840.113549.2.7", "HMAC-SHA1"),
            Map.entry("1.2.840.113549.2.9", "HMAC-SHA256"),
            Map.entry("1.2.840.113549.2.10", "HMAC-SHA384"),
            Map.entry("1.2.840.113549.2.11", "HMAC-SHA512"),
            Map.entry("1.2.643.7.1.1.4.1", "HMAC-GOST R 34.11-2012-256"),
            Map.entry("1.2.643.7.1.1.4.2", "HMAC-GOST R 34.11-2012-512"),
            Map.entry("1.2.840.113549.1.7.1", "data"),
            Map.entry("1.2.840.113549.1.7.2", "signedData"),
            Map.entry("1.2.840.113549.1.7.3", "envelopedData"),
            Map.entry("1.2.840.113549.1.7.5", "digestedData"),
            Map.entry("1.2.840.113549.1.7.6", "encryptedData"),
            Map.entry("1.2.840.113549.1.9.16.1.4", "TSTInfo (time-stamp token)"),
            Map.entry("1.2.840.113549.1.9.16.1.2", "authData")
    );

    private AlgorithmNames() {
    }

    static String name(String oid) {
        String known = NAMES.get(oid);
        if (known != null) {
            return known;
        }
        try {
            ASN1ObjectIdentifier identifier = new ASN1ObjectIdentifier(oid);
            if (FINDER.hasAlgorithmName(identifier)) {
                return FINDER.getAlgorithmName(identifier);
            }
        } catch (RuntimeException ignored) {
            // Fall through to the raw OID.
        }
        return oid;
    }

    /** "SHA-256 (2.16.840.1.101.3.4.2.1)"; the OID alone when no name is known. */
    static String nameWithOid(String oid) {
        String name = name(oid);
        return name.equals(oid) ? oid : name + " (" + oid + ")";
    }

    static String name(AlgorithmIdentifier algorithm) {
        return algorithm == null ? "none" : name(algorithm.getAlgorithm().getId());
    }

    /**
     * Describes a password-based encryption scheme with its parameters, for example
     * "PBES2: PBKDF2 (HMAC-SHA256, 10000 iterations) + AES-256-CBC".
     */
    static String passwordBasedEncryption(AlgorithmIdentifier algorithm) {
        if (algorithm == null) {
            return "none";
        }
        try {
            ASN1ObjectIdentifier oid = algorithm.getAlgorithm();
            ASN1Encodable parameters = algorithm.getParameters();
            if (PKCSObjectIdentifiers.id_PBES2.equals(oid)) {
                PBES2Parameters pbes2 = PBES2Parameters.getInstance(parameters);
                String kdf = name(pbes2.getKeyDerivationFunc().getAlgorithm().getId());
                if (PKCSObjectIdentifiers.id_PBKDF2.equals(pbes2.getKeyDerivationFunc().getAlgorithm())) {
                    PBKDF2Params pbkdf2 = PBKDF2Params.getInstance(pbes2.getKeyDerivationFunc().getParameters());
                    kdf = "PBKDF2 (" + name(pbkdf2.getPrf()) + ", " + pbkdf2.getIterationCount() + " iterations)";
                }
                return "PBES2: " + kdf + " + " + name(pbes2.getEncryptionScheme().getAlgorithm().getId());
            }
            if (oid.getId().startsWith("1.2.840.113549.1.12.1.")) {
                PKCS12PBEParams pbe = PKCS12PBEParams.getInstance(parameters);
                return name(oid.getId()) + ", " + pbe.getIterations() + " iterations";
            }
            return nameWithOid(oid.getId());
        } catch (RuntimeException exception) {
            return nameWithOid(algorithm.getAlgorithm().getId());
        }
    }
}
