package com.github.jfoboss.pemchain.ui;

import com.github.jfoboss.pemchain.model.InfoItem;
import com.github.jfoboss.pemchain.model.KeyEntry;

final class PemNode {
    enum Kind {
        CERTIFICATE,
        KEY,
        ITEM,
        ISSUE,
        WARNING,
        INFO
    }

    private final Kind kind;
    private final int certificateIndex;
    private final KeyEntry keyEntry;
    private final InfoItem item;
    private final String text;

    private PemNode(Kind kind, int certificateIndex, KeyEntry keyEntry, InfoItem item, String text) {
        this.kind = kind;
        this.certificateIndex = certificateIndex;
        this.keyEntry = keyEntry;
        this.item = item;
        this.text = text;
    }

    static PemNode certificate(int index) {
        return new PemNode(Kind.CERTIFICATE, index, null, null, null);
    }

    static PemNode key(KeyEntry entry) {
        return new PemNode(Kind.KEY, -1, entry, null, null);
    }

    static PemNode item(InfoItem item) {
        return new PemNode(Kind.ITEM, item.certificateIndex(), null, item, null);
    }

    static PemNode message(Kind kind, String text) {
        return new PemNode(kind, -1, null, null, text);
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

    InfoItem getItem() {
        return item;
    }

    String getText() {
        return text;
    }

    /** Stable identity used to keep the selection across reloads and search changes. */
    String identity() {
        return switch (kind) {
            case CERTIFICATE -> "certificate:" + certificateIndex;
            case KEY -> "key:" + keyEntry.getIndex();
            case ITEM -> "item:" + item.kind() + ":" + item.title();
            default -> kind + ":" + text;
        };
    }
}
