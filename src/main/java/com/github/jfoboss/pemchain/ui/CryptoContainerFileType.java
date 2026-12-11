package com.github.jfoboss.pemchain.ui;

import com.intellij.icons.AllIcons;
import com.intellij.openapi.fileTypes.FileType;
import com.intellij.openapi.vfs.VirtualFile;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import javax.swing.Icon;

/**
 * Binary certificate containers: PKCS#12 (.pfx/.p12), Java key stores (.jks/.jceks) and CMS / PKCS#7
 * (.p7s/.sig/.p7m/.p7b). Registered so that the IDE opens them in the explorer instead of asking
 * for a file type association; the content is still checked before the editor accepts a file.
 */
public final class CryptoContainerFileType implements FileType {
    public static final CryptoContainerFileType INSTANCE = new CryptoContainerFileType();

    private CryptoContainerFileType() {
    }

    @Override
    public @NotNull String getName() {
        return "Certificate Container";
    }

    @Override
    public @NotNull String getDescription() {
        return "PKCS#12, Java KeyStore and CMS/PKCS#7 signature files";
    }

    @Override
    public @NotNull String getDefaultExtension() {
        return "p12";
    }

    @Override
    public @NotNull Icon getIcon() {
        return AllIcons.FileTypes.Archive;
    }

    @Override
    public boolean isBinary() {
        return true;
    }

    // Declared without @Override: abstract in older platform versions, default methods in newer ones.
    public boolean isReadOnly() {
        return false;
    }

    public @Nullable String getCharset(@NotNull VirtualFile file, byte @NotNull [] content) {
        return null;
    }
}
