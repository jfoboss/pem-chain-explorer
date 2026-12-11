package com.github.jfoboss.pemchain.ui;

import com.github.jfoboss.pemchain.model.CryptoDocumentLoader;
import com.intellij.openapi.vfs.VfsUtilCore;
import com.intellij.openapi.vfs.VirtualFile;
import org.jetbrains.annotations.Nullable;

import java.util.Locale;
import java.util.Set;

final class PemFiles {
    static final long MAX_FILE_SIZE = 32L * 1024L * 1024L;
    /** Upper bound for the original data of a detached signature, read into memory to verify it. */
    static final long MAX_DATA_FILE_SIZE = 256L * 1024L * 1024L;

    /** Text (PEM) extensions; .cer/.crt may also hold DER, which is detected by content. */
    static final Set<String> TEXT_EXTENSIONS = Set.of("pem", "crt", "cer", "cert", "key");
    /** Binary containers: PKCS#12, Java key stores and CMS / PKCS#7 (signatures, bundles, encrypted). */
    static final Set<String> BINARY_EXTENSIONS = Set.of(
            "pfx", "p12", "jks", "jceks", "keystore", "truststore",
            "p7b", "p7c", "p7s", "p7m", "sig", "sgn", "cms");

    private PemFiles() {
    }

    static boolean hasSupportedExtension(@Nullable VirtualFile file) {
        if (file == null || !file.isValid() || file.isDirectory() || file.getLength() > MAX_FILE_SIZE) {
            return false;
        }
        String extension = extension(file);
        return extension != null && (TEXT_EXTENSIONS.contains(extension) || BINARY_EXTENSIONS.contains(extension));
    }

    static boolean isTextExtension(@Nullable VirtualFile file) {
        String extension = file == null ? null : extension(file);
        return extension != null && TEXT_EXTENSIONS.contains(extension);
    }

    /**
     * True when the file has a supported extension and its content is recognized: PEM objects, a DER
     * certificate, PKCS#12, JKS/JCEKS or CMS. Unrelated files with the same extension (for example an
     * OpenPGP .sig) are not claimed.
     */
    static boolean isSupported(@Nullable VirtualFile file) {
        if (!hasSupportedExtension(file)) {
            return false;
        }
        try {
            return CryptoDocumentLoader.detect(VfsUtilCore.loadBytes(file)) != CryptoDocumentLoader.Format.UNKNOWN;
        } catch (Exception ignored) {
            // An unreadable file must not break action updates or editor opening.
            return false;
        }
    }

    /** Kept for compatibility: recognized content, PEM or binary. */
    static boolean hasPemContent(@Nullable VirtualFile file) {
        return isSupported(file);
    }

    private static @Nullable String extension(VirtualFile file) {
        String extension = file.getExtension();
        return extension == null ? null : extension.toLowerCase(Locale.ROOT);
    }
}
