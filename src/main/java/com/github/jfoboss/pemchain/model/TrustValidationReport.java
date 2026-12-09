package com.github.jfoboss.pemchain.model;

import java.time.Instant;
import java.util.List;

public record TrustValidationReport(
        String storeDescription,
        String storeLocation,
        int trustAnchorCount,
        Instant checkedAt,
        List<TrustValidationResult> results
) {
    public TrustValidationReport {
        results = List.copyOf(results);
    }

    public TrustValidationResult forCertificate(int certificateIndex) {
        for (TrustValidationResult result : results) {
            if (result.certificateIndex() == certificateIndex) {
                return result;
            }
        }
        return null;
    }
}
