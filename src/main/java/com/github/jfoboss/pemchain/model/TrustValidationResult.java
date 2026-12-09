package com.github.jfoboss.pemchain.model;

import java.util.List;

public record TrustValidationResult(
        int certificateIndex,
        Status status,
        String summary,
        String details,
        List<String> path
) {
    public enum Status {
        TRUSTED("Trusted"),
        NOT_TRUSTED("Not trusted"),
        ERROR("Check failed");

        private final String displayName;

        Status(String displayName) {
            this.displayName = displayName;
        }

        public String getDisplayName() {
            return displayName;
        }
    }

    public TrustValidationResult {
        path = List.copyOf(path);
    }

    public String pathText() {
        return String.join(" → ", path);
    }
}
