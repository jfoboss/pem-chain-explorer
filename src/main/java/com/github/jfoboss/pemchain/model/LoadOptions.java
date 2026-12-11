package com.github.jfoboss.pemchain.model;

/**
 * Inputs that are not part of the file itself.
 *
 * @param password             key store / PKCS#12 password, or null to try the defaults only
 * @param detachedContent      the signed data for a detached CMS signature, or null
 * @param detachedContentName  display name of {@code detachedContent}
 */
public record LoadOptions(char[] password, byte[] detachedContent, String detachedContentName) {
    public static final LoadOptions NONE = new LoadOptions(null, null, null);

    public LoadOptions withPassword(char[] newPassword) {
        return new LoadOptions(newPassword, detachedContent, detachedContentName);
    }

    public LoadOptions withDetachedContent(byte[] content, String name) {
        return new LoadOptions(password, content, name);
    }
}
