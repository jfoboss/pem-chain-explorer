package com.github.jfoboss.pemchain.model;

import java.util.List;

/**
 * A non-certificate node shown in the explorer: a container summary, a CMS signer or a key store entry.
 *
 * @param certificateIndex index of the related certificate in {@link PemDocument#getCertificates()}, or -1
 * @param asn1             optional ASN.1 dump shown on the ASN.1 tab, or null
 */
public record InfoItem(
        Kind kind,
        String title,
        String subtitle,
        Status status,
        List<CertificateInfo.Row> rows,
        int certificateIndex,
        String asn1
) {
    public enum Kind {
        CONTAINER,
        SIGNER,
        ENTRY
    }

    public enum Status {
        OK,
        WARNING,
        ERROR,
        NEUTRAL
    }

    public InfoItem {
        rows = List.copyOf(rows);
    }
}
