package com.github.jfoboss.pemchain.model;

import java.util.List;

public final class KeyEntry {
    private final int index;
    private final String format;
    private final String algorithm;
    private final int keySize;
    private final boolean encrypted;
    private final String label;
    private final List<CertificateInfo.Row> attributes;

    public KeyEntry(int index, String format, String algorithm, int keySize, boolean encrypted) {
        this(index, format, algorithm, keySize, encrypted, null, List.of());
    }

    public KeyEntry(
            int index,
            String format,
            String algorithm,
            int keySize,
            boolean encrypted,
            String label,
            List<CertificateInfo.Row> attributes
    ) {
        this.index = index;
        this.format = format;
        this.algorithm = algorithm;
        this.keySize = keySize;
        this.encrypted = encrypted;
        this.label = label;
        this.attributes = List.copyOf(attributes);
    }

    public int getIndex() {
        return index;
    }

    public String getFormat() {
        return format;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public int getKeySize() {
        return keySize;
    }

    public boolean isEncrypted() {
        return encrypted;
    }

    /** Key store alias or PKCS#12 friendly name, or null. */
    public String getLabel() {
        return label;
    }

    /** Container-specific details (friendly name, local key id, protection algorithm, paired certificate). */
    public List<CertificateInfo.Row> getAttributes() {
        return attributes;
    }

    public String describe() {
        String prefix = label == null ? "" : label + " · ";
        if (encrypted) {
            return prefix + format + (format.toLowerCase().contains("secret") ? ", encrypted" : ", encrypted private key")
                    + (algorithm != null && !algorithm.equals("Encrypted") && !algorithm.equals("Secret key")
                    ? " (" + algorithm + ")" : "");
        }
        return prefix + format + ", " + algorithm + (keySize > 0 ? " " + keySize : "");
    }
}
