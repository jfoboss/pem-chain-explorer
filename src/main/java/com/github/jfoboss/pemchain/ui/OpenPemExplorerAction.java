package com.github.jfoboss.pemchain.ui;

import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.actionSystem.CommonDataKeys;
import com.intellij.openapi.fileEditor.FileEditorManager;
import com.intellij.openapi.project.DumbAwareAction;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import com.intellij.openapi.vfs.VirtualFile;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

public final class OpenPemExplorerAction extends DumbAwareAction {

    @Override
    public @NotNull ActionUpdateThread getActionUpdateThread() {
        return ActionUpdateThread.EDT;
    }

    @Override
    public void update(@NotNull AnActionEvent event) {
        Project project = event.getProject();
        VirtualFile file = findFile(event, project);
        event.getPresentation().setEnabledAndVisible(project != null && PemFiles.hasSupportedExtension(file));
    }

    @Override
    public void actionPerformed(@NotNull AnActionEvent event) {
        Project project = event.getProject();
        VirtualFile file = findFile(event, project);
        if (project == null || file == null) {
            return;
        }
        open(project, file);
    }

    static void open(@NotNull Project project, @NotNull VirtualFile file) {
        if (!PemFiles.isSupported(file)) {
            Messages.showErrorDialog(
                    project,
                    "No supported certificates, keys, key store or CMS signature were found in " + file.getName() + ".",
                    "PEM Chain Explorer"
            );
            return;
        }

        FileEditorManager editorManager = FileEditorManager.getInstance(project);
        if (!editorManager.isFileOpen(file)) {
            editorManager.openFile(file, true);
        }
        editorManager.setSelectedEditor(file, PemFileEditorProvider.PROVIDER_ID);
    }

    private static @Nullable VirtualFile findFile(@NotNull AnActionEvent event, @Nullable Project project) {
        VirtualFile file = event.getData(CommonDataKeys.VIRTUAL_FILE);
        if (file != null) {
            return file;
        }
        if (project == null) {
            return null;
        }
        VirtualFile[] selectedFiles = FileEditorManager.getInstance(project).getSelectedFiles();
        return selectedFiles.length > 0 ? selectedFiles[0] : null;
    }
}
