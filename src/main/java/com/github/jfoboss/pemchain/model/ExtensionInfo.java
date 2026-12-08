package com.github.jfoboss.pemchain.model;

public final class ExtensionInfo {
    private final String oid;
    private final String name;
    private final boolean critical;
    private final String summary;
    private final String asn1Dump;

    public ExtensionInfo(String oid, String name, boolean critical, String summary, String asn1Dump) {
        this.oid = oid;
        this.name = name;
        this.critical = critical;
        this.summary = summary;
        this.asn1Dump = asn1Dump;
    }

    public String getOid() {
        return oid;
    }

    public String getName() {
        return name;
    }

    public boolean isCritical() {
        return critical;
    }

    public String getSummary() {
        return summary;
    }

    public String getAsn1Dump() {
        return asn1Dump;
    }
}
