package com.github.jfoboss.pemchain.model;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Provider;

/**
 * Keeps the plugin's cryptography isolated from providers configured by the IDE.
 */
final class CryptoProviders {
    private static final Provider BOUNCY_CASTLE = new BouncyCastleProvider();

    private CryptoProviders() {
    }

    static Provider bouncyCastle() {
        return BOUNCY_CASTLE;
    }
}
