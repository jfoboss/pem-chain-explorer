package com.github.jfoboss.pemchain.model;

public final class KeyEntry {
    private final int index;
    private final String format;
    private final String algorithm;
    private final int keySize;
    private final boolean encrypted;

    public KeyEntry(int index, String format, String algorithm, int keySize, boolean encrypted) {
        this.index = index;
        this.format = format;
        this.algorithm = algorithm;
        this.keySize = keySize;
        this.encrypted = encrypted;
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

    public String describe() {
        if (encrypted) {
            return format + ", encrypted private key";
        }
        return format + ", " + algorithm + (keySize > 0 ? " " + keySize : "");
    }
}
