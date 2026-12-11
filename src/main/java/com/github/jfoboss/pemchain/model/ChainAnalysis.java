package com.github.jfoboss.pemchain.model;

import javax.security.auth.x500.X500Principal;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.SignatureException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

public final class ChainAnalysis {
    private final List<AnalyzedCertificate> certificates;
    private final List<Integer> roots;

    private ChainAnalysis(List<AnalyzedCertificate> certificates, List<Integer> roots) {
        this.certificates = certificates;
        this.roots = roots;
    }

    public static ChainAnalysis analyze(PemDocument document) {
        List<AnalyzedCertificate> result = new ArrayList<>();
        for (CertificateEntry entry : document.getCertificates()) {
            result.add(new AnalyzedCertificate(entry.getIndex(), entry.getCertificate()));
        }

        for (AnalyzedCertificate child : result) {
            resolveIssuer(child, result);
        }
        removeCycles(result);

        List<Integer> roots = new ArrayList<>();
        for (AnalyzedCertificate certificate : result) {
            certificate.clearChildren();
        }
        for (AnalyzedCertificate certificate : result) {
            if (certificate.getParentIndex() < 0) {
                roots.add(certificate.getIndex());
            } else {
                result.get(certificate.getParentIndex()).addChild(certificate.getIndex());
            }
        }
        return new ChainAnalysis(result, roots);
    }

    private static void resolveIssuer(AnalyzedCertificate child, List<AnalyzedCertificate> certificates) {
        X509Certificate certificate = child.getCertificate();
        X500Principal issuer = certificate.getIssuerX500Principal();
        X500Principal subject = certificate.getSubjectX500Principal();
        boolean distinguishedNameCandidate = false;
        boolean unsupportedVerification = false;

        if (issuer.equals(subject)) {
            distinguishedNameCandidate = true;
            Verification verification = verify(certificate, certificate);
            if (verification == Verification.VALID) {
                child.setSelfSigned(true);
                child.setIssuerIndex(child.getIndex());
                child.setSignatureStatus(AnalyzedCertificate.SignatureStatus.VALID);
                return;
            }
            unsupportedVerification = verification == Verification.NOT_VERIFIED;
        }

        for (AnalyzedCertificate candidate : certificates) {
            if (candidate.getIndex() == child.getIndex()) {
                continue;
            }
            if (!issuer.equals(candidate.getCertificate().getSubjectX500Principal())) {
                continue;
            }
            distinguishedNameCandidate = true;
            Verification verification = verify(certificate, candidate.getCertificate());
            if (verification == Verification.VALID) {
                child.setParentIndex(candidate.getIndex());
                child.setIssuerIndex(candidate.getIndex());
                child.setSignatureStatus(AnalyzedCertificate.SignatureStatus.VALID);
                if (candidate.getCertificate().getBasicConstraints() < 0) {
                    child.addIssue("Issuer certificate is not a CA");
                }
                boolean[] keyUsage = candidate.getCertificate().getKeyUsage();
                if (keyUsage != null && keyUsage.length > 5 && !keyUsage[5]) {
                    child.addIssue("Issuer key usage does not allow certificate signing");
                }
                return;
            }
            unsupportedVerification |= verification == Verification.NOT_VERIFIED;
        }

        if (distinguishedNameCandidate) {
            child.setSignatureStatus(unsupportedVerification
                    ? AnalyzedCertificate.SignatureStatus.NOT_VERIFIED
                    : AnalyzedCertificate.SignatureStatus.INVALID);
            child.addIssue(unsupportedVerification
                    ? "Issuer signature could not be verified with the available algorithms"
                    : "Issuer signature is invalid");
        } else {
            child.setMissingIssuer(true);
            child.setSignatureStatus(AnalyzedCertificate.SignatureStatus.NOT_VERIFIED);
            child.addIssue("Issuer not found: " + CertificateInfo.commonName(issuer));
        }
    }

    private static Verification verify(X509Certificate child, X509Certificate issuer) {
        try {
            child.verify(issuer.getPublicKey(), CryptoProviders.bouncyCastle());
            return Verification.VALID;
        } catch (InvalidKeyException | SignatureException exception) {
            return Verification.INVALID;
        } catch (GeneralSecurityException | RuntimeException exception) {
            return Verification.NOT_VERIFIED;
        }
    }

    private static void removeCycles(List<AnalyzedCertificate> certificates) {
        for (AnalyzedCertificate certificate : certificates) {
            int parent = certificate.getParentIndex();
            if (parent < 0) {
                continue;
            }
            Set<Integer> visited = new HashSet<>();
            visited.add(certificate.getIndex());
            int cursor = parent;
            while (cursor >= 0 && visited.add(cursor)) {
                cursor = certificates.get(cursor).getParentIndex();
            }
            if (cursor >= 0) {
                certificate.setParentIndex(-1);
                certificate.addIssue("Certificate chain contains a loop");
            }
        }
    }

    public List<AnalyzedCertificate> getCertificates() {
        return certificates;
    }

    public List<Integer> getRoots() {
        return roots;
    }

    public List<AnalyzedCertificate> getChain(AnalyzedCertificate certificate) {
        List<AnalyzedCertificate> chain = new ArrayList<>();
        Set<Integer> visited = new HashSet<>();
        AnalyzedCertificate cursor = certificate;
        while (cursor != null && visited.add(cursor.getIndex())) {
            chain.add(cursor);
            cursor = cursor.getParentIndex() >= 0 ? certificates.get(cursor.getParentIndex()) : null;
        }
        return chain;
    }

    /**
     * The certificate to show first among {@code candidates}: the first end-entity (non-CA)
     * certificate in file order, otherwise the first candidate in file order, or -1.
     * End-entity certificates carry the DNS names, e-mail addresses and signer identities users look
     * for, while the top of a chain tree is usually a CA.
     */
    public int preferredCertificate(Collection<Integer> candidates) {
        int fallback = -1;
        for (int index : new TreeSet<>(candidates)) {
            if (index < 0 || index >= certificates.size()) {
                continue;
            }
            if (fallback < 0) {
                fallback = index;
            }
            if (certificates.get(index).getCertificate().getBasicConstraints() < 0) {
                return index;
            }
        }
        return fallback;
    }

    public boolean isChainComplete(AnalyzedCertificate certificate) {
        List<AnalyzedCertificate> chain = getChain(certificate);
        if (chain.isEmpty()) {
            return false;
        }
        for (AnalyzedCertificate entry : chain) {
            if (entry.getSignatureStatus() != AnalyzedCertificate.SignatureStatus.VALID
                    || !entry.getIssues().isEmpty()) {
                return false;
            }
        }
        return chain.get(chain.size() - 1).isSelfSigned();
    }

    private enum Verification {
        VALID,
        INVALID,
        NOT_VERIFIED
    }
}
