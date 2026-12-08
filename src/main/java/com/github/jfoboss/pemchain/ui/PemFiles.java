package com.github.jfoboss.pemchain.ui;

import com.intellij.openapi.vfs.VfsUtilCore;
import com.intellij.openapi.vfs.VirtualFile;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.nio.charset.StandardCharsets;
import java.util.Set;

final class PemFiles {
    static final long MAX_FILE_SIZE = 8L * 1024L * 1024L;

    private static final Set<String> EXTENSIONS = Set.of("pem", "crt", "cer", "cert", "key");
    private static final String[] PEM_HEADERS = {
            "-----BEGIN CERTIFICATE-----",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN DSA PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----"
    };

    private PemFiles() {
    }

    static boolean hasSupportedExtension(@Nullable VirtualFile file) {
        if (file == null || !file.isValid() || file.isDirectory() || file.getLength() > MAX_FILE_SIZE) {
            return false;
        }
        String extension = file.getExtension();
        return extension != null && EXTENSIONS.contains(extension.toLowerCase());
    }

    static boolean hasPemContent(@Nullable VirtualFile file) {
        if (!hasSupportedExtension(file)) {
            return false;
        }
        try {
            String text = new String(VfsUtilCore.loadBytes(file), StandardCharsets.UTF_8);
            for (String header : PEM_HEADERS) {
                if (text.contains(header)) {
                    return true;
                }
            }
        } catch (Exception ignored) {
            // An unreadable file must not break action updates or editor opening.
        }
        return false;
    }
}
