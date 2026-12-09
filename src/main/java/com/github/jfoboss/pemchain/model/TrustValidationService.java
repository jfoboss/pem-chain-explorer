package com.github.jfoboss.pemchain.model;

import java.security.GeneralSecurityException;
import java.security.cert.CertPath;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Performs offline PKIX path building and validation against an explicit trust store. */
public final class TrustValidationService {
    private TrustValidationService() {
    }

    public static TrustValidationReport validate(
            PemDocument document,
            TrustStoreService.Store store,
            Instant checkedAt
    ) {
        List<TrustValidationResult> results = new ArrayList<>();
        for (CertificateEntry entry : document.getCertificates()) {
            results.add(validateCertificate(entry, document, store, checkedAt));
        }
        return new TrustValidationReport(store.description(), store.location(), store.getAnchorCount(),
                checkedAt, results);
    }

    private static TrustValidationResult validateCertificate(
            CertificateEntry entry,
            PemDocument document,
            TrustStoreService.Store store,
            Instant checkedAt
    ) {
        X509Certificate target = entry.getCertificate();
        String targetName = CertificateInfo.displayName(target);
        Date validationDate = Date.from(checkedAt);
        try {
            target.checkValidity(validationDate);
            if (isDirectTrustAnchor(target, store.anchors())) {
                return trusted(entry.getIndex(), List.of(targetName),
                        "The certificate is itself a trusted anchor in the selected store.");
            }

            Set<X509Certificate> availableCertificates = new LinkedHashSet<>();
            for (CertificateEntry certificate : document.getCertificates()) {
                availableCertificates.add(certificate.getCertificate());
            }
            for (TrustAnchor anchor : store.anchors()) {
                if (anchor.getTrustedCert() != null) {
                    availableCertificates.add(anchor.getTrustedCert());
                }
            }

            X509CertSelector selector = new X509CertSelector();
            selector.setCertificate(target);
            PKIXBuilderParameters parameters = new PKIXBuilderParameters(store.anchors(), selector);
            parameters.setDate(validationDate);
            parameters.setRevocationEnabled(false);
            parameters.addCertStore(CertStore.getInstance("Collection",
                    new CollectionCertStoreParameters(availableCertificates)));

            CertPathBuilder builder = CertPathBuilder.getInstance("PKIX", CryptoProviders.bouncyCastle());
            PKIXCertPathBuilderResult built = (PKIXCertPathBuilderResult) builder.build(parameters);
            CertPath path = built.getCertPath();
            CertPathValidator validator = CertPathValidator.getInstance("PKIX", CryptoProviders.bouncyCastle());
            validator.validate(path, parameters);

            X509Certificate anchorCertificate = built.getTrustAnchor().getTrustedCert();
            if (anchorCertificate != null) {
                anchorCertificate.checkValidity(validationDate);
            }
            List<String> pathNames = new ArrayList<>();
            for (Certificate certificate : path.getCertificates()) {
                pathNames.add(CertificateInfo.displayName((X509Certificate) certificate));
            }
            pathNames.add(anchorCertificate == null
                    ? "Trusted anchor"
                    : CertificateInfo.displayName(anchorCertificate));
            return trusted(entry.getIndex(), pathNames,
                    "PKIX certification path building and validation succeeded.");
        } catch (CertPathBuilderException exception) {
            return notTrusted(entry.getIndex(), "No trusted certification path",
                    "The selected store cannot build a trusted path for " + targetName + ". "
                            + "Add the required intermediate certificate to the bundle or select the correct cacerts. "
                            + reason(exception));
        } catch (CertPathValidatorException exception) {
            return notTrusted(entry.getIndex(), "PKIX validation failed",
                    failureDetails(exception, targetName));
        } catch (CertificateExpiredException | CertificateNotYetValidException exception) {
            return notTrusted(entry.getIndex(), "Certificate is outside its validity period", reason(exception));
        } catch (CertificateException exception) {
            return new TrustValidationResult(entry.getIndex(), TrustValidationResult.Status.ERROR,
                    "Certificate encoding could not be read", reason(exception), List.of());
        } catch (GeneralSecurityException | RuntimeException exception) {
            return new TrustValidationResult(entry.getIndex(), TrustValidationResult.Status.ERROR,
                    "Trust validation could not be completed", reason(exception), List.of());
        }
    }

    private static boolean isDirectTrustAnchor(X509Certificate target, Set<TrustAnchor> anchors)
            throws CertificateException {
        byte[] encoded = target.getEncoded();
        for (TrustAnchor anchor : anchors) {
            X509Certificate certificate = anchor.getTrustedCert();
            if (certificate != null && Arrays.equals(encoded, certificate.getEncoded())) {
                return true;
            }
        }
        return false;
    }

    private static TrustValidationResult trusted(int index, List<String> path, String details) {
        return new TrustValidationResult(index, TrustValidationResult.Status.TRUSTED,
                "Trusted by the selected store", details + " Revocation and hostname were not checked.", path);
    }

    private static TrustValidationResult notTrusted(int index, String summary, String details) {
        return new TrustValidationResult(index, TrustValidationResult.Status.NOT_TRUSTED,
                summary, details, List.of());
    }

    private static String failureDetails(CertPathValidatorException exception, String targetName) {
        StringBuilder details = new StringBuilder("PKIX validation failed for ").append(targetName);
        CertPath path = exception.getCertPath();
        int index = exception.getIndex();
        if (path != null && index >= 0 && index < path.getCertificates().size()
                && path.getCertificates().get(index) instanceof X509Certificate certificate) {
            details.append(" at ").append(CertificateInfo.displayName(certificate));
        }
        details.append(". ").append(reason(exception));
        return details.toString();
    }

    private static String reason(Throwable throwable) {
        Throwable cursor = throwable;
        while (cursor.getCause() != null && cursor.getCause() != cursor) {
            cursor = cursor.getCause();
        }
        String message = cursor.getMessage();
        if (message == null || message.isBlank()) {
            message = throwable.getMessage();
        }
        return message == null || message.isBlank()
                ? throwable.getClass().getSimpleName()
                : message.replaceAll("\\s+", " ").trim();
    }
}
