package com.github.jfoboss.pemchain.ui;

import com.intellij.openapi.fileEditor.FileEditor;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.ui.EditorNotificationPanel;
import com.intellij.ui.EditorNotificationProvider;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import javax.swing.JComponent;
import java.util.function.Function;

public final class PemEditorNotificationProvider implements EditorNotificationProvider, DumbAware {

    @Override
    public @Nullable Function<? super FileEditor, ? extends JComponent> collectNotificationData(
            @NotNull Project project,
            @NotNull VirtualFile file
    ) {
        if (!PemFiles.isSupported(file)) {
            return null;
        }
        return fileEditor -> {
            if (fileEditor instanceof PemFileEditor) {
                return null;
            }
            EditorNotificationPanel panel = new EditorNotificationPanel(
                    fileEditor, EditorNotificationPanel.Status.Info
            );
            panel.setText("Certificates, keys or signatures detected");
            panel.createActionLabel("Open PEM Chain Explorer", () -> OpenPemExplorerAction.open(project, file));
            return panel;
        };
    }
}
