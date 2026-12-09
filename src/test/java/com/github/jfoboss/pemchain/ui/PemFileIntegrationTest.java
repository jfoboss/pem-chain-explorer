package com.github.jfoboss.pemchain.ui;

import com.github.jfoboss.pemchain.model.PemDocument;
import com.github.jfoboss.pemchain.model.TrustStoreService;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.actionSystem.CommonDataKeys;
import com.intellij.openapi.actionSystem.DataContext;
import com.intellij.openapi.fileEditor.FileEditor;
import com.intellij.openapi.fileEditor.FileEditorProvider;
import com.intellij.openapi.fileEditor.ex.FileEditorProviderManager;
import com.intellij.openapi.fileTypes.FileTypeManager;
import com.intellij.openapi.fileTypes.PlainTextFileType;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.testFramework.LightVirtualFile;
import com.intellij.testFramework.TestActionEvent;
import com.intellij.testFramework.fixtures.BasePlatformTestCase;

import javax.swing.JTabbedPane;
import java.awt.Component;
import java.awt.Container;
import java.util.List;

public final class PemFileIntegrationTest extends BasePlatformTestCase {

    public void testPemFileTypeIsRegistered() {
        assertSame(PemFileType.INSTANCE, FileTypeManager.getInstance().getFileTypeByExtension("pem"));
        assertSame(PemFileType.INSTANCE, FileTypeManager.getInstance().getFileTypeByExtension("key"));
        assertTrue(PemFileType.INSTANCE.isSecondary());
    }

    public void testPlainTextAssociationDoesNotHidePemEditorEntryPoints() {
        VirtualFile file = new LightVirtualFile(
                "bundle.pem",
                PlainTextFileType.INSTANCE,
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        );

        assertTrue(new PemFileEditorProvider().accept(getProject(), file));
        assertNotNull(new PemEditorNotificationProvider().collectNotificationData(getProject(), file));

        OpenPemExplorerAction action = new OpenPemExplorerAction();
        DataContext context = dataId -> {
            if (CommonDataKeys.PROJECT.is(dataId)) {
                return getProject();
            }
            if (CommonDataKeys.VIRTUAL_FILE.is(dataId)) {
                return file;
            }
            return null;
        };
        AnActionEvent event = TestActionEvent.createTestEvent(action, context);
        action.update(event);
        assertTrue(event.getPresentation().isEnabledAndVisible());
    }

    public void testRegisteredProviderCreatesPemEditor() {
        VirtualFile file = myFixture.addFileToProject(
                "bundle.pem",
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        ).getVirtualFile();

        FileEditorProvider provider = FileEditorProviderManager.getInstance()
                .getProvider(PemFileEditorProvider.PROVIDER_ID);
        assertTrue(provider instanceof PemFileEditorProvider);
        assertTrue(provider.accept(getProject(), file));

        FileEditor editor = provider.createEditor(getProject(), file);
        try {
            assertTrue(editor instanceof PemFileEditor);
            JTabbedPane tabs = findTabs(editor.getComponent());
            assertNotNull(tabs);
            assertEquals(4, tabs.getTabCount());
            assertEquals("Details", tabs.getTitleAt(0));
            assertEquals("DNS names", tabs.getTitleAt(1));
            assertEquals("Extensions", tabs.getTitleAt(2));
            assertEquals("ASN.1", tabs.getTitleAt(3));
        } finally {
            provider.disposeEditor(editor);
        }
    }

    private static JTabbedPane findTabs(Component component) {
        if (component instanceof JTabbedPane tabs) {
            return tabs;
        }
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                JTabbedPane tabs = findTabs(child);
                if (tabs != null) {
                    return tabs;
                }
            }
        }
        return null;
    }

    public void testNonPemTextIsNotClaimedByEditorProvider() {
        VirtualFile file = new LightVirtualFile("notes.pem", PlainTextFileType.INSTANCE, "ordinary text");
        assertFalse(new PemFileEditorProvider().accept(getProject(), file));
        assertNull(new PemEditorNotificationProvider().collectNotificationData(getProject(), file));
    }

    public void testTrustValidationDialogUsesIdeRuntimeByDefault() {
        PemDocument emptyDocument = new PemDocument(List.of(), List.of(), List.of());
        TrustValidationDialog dialog = new TrustValidationDialog(getProject(), emptyDocument, report -> {
        });
        try {
            assertEquals("Certificate Trust Validation", dialog.getTitle());
            assertEquals(TrustStoreService.Kind.IDE_RUNTIME, dialog.selectedKind());
        } finally {
            dialog.close(com.intellij.openapi.ui.DialogWrapper.OK_EXIT_CODE);
        }
    }
}
