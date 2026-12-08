package com.github.jfoboss.pemchain.ui;

import com.intellij.openapi.fileEditor.FileEditor;
import com.intellij.openapi.fileEditor.FileEditorPolicy;
import com.intellij.openapi.fileEditor.FileEditorProvider;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.vfs.VirtualFile;
import org.jetbrains.annotations.NotNull;

public final class PemFileEditorProvider implements FileEditorProvider, DumbAware {
    static final String PROVIDER_ID = "pem-chain-explorer";

    @Override
    public boolean accept(@NotNull Project project, @NotNull VirtualFile file) {
        return PemFiles.hasPemContent(file);
    }

    @Override
    public @NotNull FileEditor createEditor(@NotNull Project project, @NotNull VirtualFile file) {
        return new PemFileEditor(project, file);
    }

    @Override
    public @NotNull String getEditorTypeId() {
        return PROVIDER_ID;
    }

    @Override
    public @NotNull FileEditorPolicy getPolicy() {
        return FileEditorPolicy.PLACE_BEFORE_DEFAULT_EDITOR;
    }
}
