package com.github.jfoboss.pemchain.ui;

import com.intellij.openapi.fileTypes.LanguageFileType;
import com.intellij.openapi.fileTypes.PlainTextLanguage;
import com.intellij.icons.AllIcons;
import org.jetbrains.annotations.NotNull;

import javax.swing.Icon;

public final class PemFileType extends LanguageFileType {
    public static final PemFileType INSTANCE = new PemFileType();

    private PemFileType() {
        // PEM is a text container, not a new programming language. Marking the
        // file type secondary avoids taking ownership of PlainTextLanguage.
        super(PlainTextLanguage.INSTANCE, true);
    }

    @Override
    public @NotNull String getName() {
        return "PEM";
    }

    @Override
    public @NotNull String getDescription() {
        return "PEM certificates and private keys";
    }

    @Override
    public @NotNull String getDefaultExtension() {
        return "pem";
    }

    @Override
    public @NotNull Icon getIcon() {
        return AllIcons.FileTypes.Text;
    }
}
