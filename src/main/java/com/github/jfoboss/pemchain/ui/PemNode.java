package com.github.jfoboss.pemchain.ui;

import com.github.jfoboss.pemchain.model.KeyEntry;

final class PemNode {
    enum Kind {
        CERTIFICATE,
        KEY,
        ISSUE,
        WARNING,
        INFO
    }

    private final Kind kind;
    private final int certificateIndex;
    private final KeyEntry keyEntry;
    private final String text;

    private PemNode(Kind kind, int certificateIndex, KeyEntry keyEntry, String text) {
        this.kind = kind;
        this.certificateIndex = certificateIndex;
        this.keyEntry = keyEntry;
        this.text = text;
    }

    static PemNode certificate(int index) {
        return new PemNode(Kind.CERTIFICATE, index, null, null);
    }

    static PemNode key(KeyEntry entry) {
        return new PemNode(Kind.KEY, -1, entry, null);
    }

    static PemNode message(Kind kind, String text) {
        return new PemNode(kind, -1, null, text);
    }

    Kind getKind() {
        return kind;
    }

    int getCertificateIndex() {
        return certificateIndex;
    }

    KeyEntry getKeyEntry() {
        return keyEntry;
    }

    String getText() {
        return text;
    }
}
