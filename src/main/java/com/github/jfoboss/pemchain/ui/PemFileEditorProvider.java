package com.github.jfoboss.pemchain.ui;

import com.intellij.openapi.fileEditor.FileEditor;
import com.intellij.openapi.fileEditor.FileEditorPolicy;
import com.intellij.openapi.fileEditor.FileEditorProvider;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.vfs.VfsUtilCore;
import com.intellij.openapi.vfs.VirtualFile;
import org.jetbrains.annotations.NotNull;

import java.nio.charset.StandardCharsets;
import java.util.Set;

public final class PemFileEditorProvider implements FileEditorProvider, DumbAware {
    private static final Set<String> EXTENSIONS = Set.of("pem", "crt", "cer", "cert", "key");
    private static final long MAX_FILE_SIZE = 8L * 1024L * 1024L;

    @Override
    public boolean accept(@NotNull Project project, @NotNull VirtualFile file) {
        if (file.isDirectory() || file.getLength() > MAX_FILE_SIZE) {
            return false;
        }
        String extension = file.getExtension();
        if (extension == null || !EXTENSIONS.contains(extension.toLowerCase())) {
            return false;
        }
        try {
            String prefix = new String(VfsUtilCore.loadBytes(file), StandardCharsets.UTF_8);
            return prefix.contains("-----BEGIN CERTIFICATE-----")
                    || prefix.contains("-----BEGIN PRIVATE KEY-----")
                    || prefix.contains("-----BEGIN RSA PRIVATE KEY-----")
                    || prefix.contains("-----BEGIN EC PRIVATE KEY-----")
                    || prefix.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----");
        } catch (Exception exception) {
            return false;
        }
    }

    @Override
    public @NotNull FileEditor createEditor(@NotNull Project project, @NotNull VirtualFile file) {
        return new PemFileEditor(project, file);
    }

    @Override
    public @NotNull String getEditorTypeId() {
        return "pem-chain-explorer";
    }

    @Override
    public @NotNull FileEditorPolicy getPolicy() {
        return FileEditorPolicy.NONE;
    }
}
