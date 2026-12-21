package com.github.jfoboss.pemchain.model;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Loads explicit sets of trust anchors without changing IDE-wide TLS settings. */
public final class TrustStoreService {
    private static final char[] DEFAULT_CACERTS_PASSWORD = "changeit".toCharArray();

    private TrustStoreService() {
    }

    public enum Kind {
        IDE_RUNTIME("IDE Java runtime (default)"),
        OPERATING_SYSTEM("Operating system"),
        EXTERNAL_FILE("External cacerts / PEM");

        private final String displayName;

        Kind(String displayName) {
            this.displayName = displayName;
        }

        public String getDisplayName() {
            return displayName;
        }

        @Override
        public String toString() {
            return displayName;
        }
    }

    public record Store(String description, String location, Set<TrustAnchor> anchors) {
        public Store {
            anchors = Collections.unmodifiableSet(new LinkedHashSet<>(anchors));
        }

        public int getAnchorCount() {
            return anchors.size();
        }
    }

    public static Store loadIdeRuntime() throws GeneralSecurityException, IOException {
        String configuredPath = System.getProperty("javax.net.ssl.trustStore");
        Path path = configuredPath == null || configuredPath.isBlank()
                ? ideRuntimeCacertsPath()
                : Path.of(configuredPath).toAbsolutePath().normalize();
        String configuredPassword = System.getProperty("javax.net.ssl.trustStorePassword");
        char[] password = configuredPassword == null
                ? DEFAULT_CACERTS_PASSWORD.clone()
                : configuredPassword.toCharArray();
        String configuredType = System.getProperty("javax.net.ssl.trustStoreType");
        return load(path, password, configuredType, "IDE Java runtime");
    }

    public static Store loadExternal(Path path, char[] password) throws GeneralSecurityException, IOException {
        return load(path, password, null, "External trust store");
    }

    public static Path ideRuntimeCacertsPath() {
        return Path.of(System.getProperty("java.home"), "lib", "security", "cacerts")
                .toAbsolutePath().normalize();
    }

    public static Store loadOperatingSystem() throws GeneralSecurityException, IOException {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            return loadNativeKeyStore("Windows-ROOT", "Windows operating system");
        }
        if (os.contains("mac")) {
            return loadNativeKeyStore("KeychainStore", "macOS keychain");
        }
        if (os.contains("linux")) {
            return loadLinuxSystemBundle();
        }
        throw new GeneralSecurityException("Operating-system trust is not supported on " + os
                + ". Select an external cacerts or PEM file instead.");
    }

    public static String operatingSystemLocation() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            return "Windows-ROOT (native KeyStore)";
        }
        if (os.contains("mac")) {
            return "KeychainStore (native KeyStore)";
        }
        if (os.contains("linux")) {
            return "First available system CA bundle: " + String.join(", ", linuxCaBundlePaths().stream()
                    .map(Path::toString).toList());
        }
        return "Unsupported operating system";
    }

    private static Store loadLinuxSystemBundle() throws GeneralSecurityException, IOException {
        List<Path> candidates = linuxCaBundlePaths();
        List<Path> existing = candidates.stream().filter(Files::isRegularFile).toList();
        if (existing.isEmpty()) {
            throw new IOException("No standard Linux CA bundle was found. Select a PEM file explicitly.");
        }
        IOException lastFailure = null;
        for (Path path : existing) {
            try {
                return loadPem(path, "Linux operating system");
            } catch (IOException exception) {
                lastFailure = exception;
            }
        }
        throw lastFailure == null ? new IOException("Unable to load the Linux CA bundle") : lastFailure;
    }

    private static List<Path> linuxCaBundlePaths() {
        return List.of(
                Path.of("/etc/ssl/certs/ca-certificates.crt"),
                Path.of("/etc/pki/tls/certs/ca-bundle.crt"),
                Path.of("/etc/ssl/ca-bundle.pem"),
                Path.of("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"),
                Path.of("/etc/ssl/cert.pem")
        );
    }

    private static Store loadNativeKeyStore(String type, String description)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = KeyStore.getInstance(type);
        keyStore.load(null, null);
        return fromKeyStore(keyStore, description, type, type);
    }

    private static Store load(Path path, char[] password, String configuredType, String description)
            throws GeneralSecurityException, IOException {
        Path normalized = path.toAbsolutePath().normalize();
        if (!Files.isRegularFile(normalized)) {
            throw new IOException("Trust store does not exist: " + normalized);
        }
        if (configuredType == null && isPem(normalized)) {
            return loadPem(normalized, description);
        }

        List<String> types = configuredType == null || configuredType.isBlank()
                ? List.of("JKS", "PKCS12")
                : List.of(configuredType);
        GeneralSecurityException lastSecurityFailure = null;
        IOException lastIoFailure = null;
        for (String type : types) {
            try {
                KeyStore keyStore = keyStoreInstance(type);
                try (var input = Files.newInputStream(normalized)) {
                    keyStore.load(input, password);
                } catch (IOException exception) {
                    // Some JDK cacerts files have no integrity password. Bouncy Castle rejects
                    // a non-null password for them, while the JDK keytool still opens them.
                    if (password == null || password.length == 0
                            || exception.getMessage() == null
                            || !exception.getMessage().contains("does not require one")) {
                        throw exception;
                    }
                    keyStore = keyStoreInstance(type);
                    try (var input = Files.newInputStream(normalized)) {
                        keyStore.load(input, null);
                    }
                }
                return fromKeyStore(keyStore, description, type, normalized.toString());
            } catch (GeneralSecurityException exception) {
                lastSecurityFailure = exception;
            } catch (IOException exception) {
                lastIoFailure = exception;
            }
        }
        IOException failure = new IOException("Unable to read trust store as " + String.join(" or ", types)
                + ". Check the file format and password.");
        if (lastIoFailure != null) {
            failure.initCause(lastIoFailure);
        } else if (lastSecurityFailure != null) {
            failure.initCause(lastSecurityFailure);
        }
        throw failure;
    }

    /**
     * Bouncy Castle has no JKS implementation, so a configured {@code javax.net.ssl.trustStoreType=JKS}
     * (as on Debian/Ubuntu cacerts) must fall back to the JDK provider.
     */
    static KeyStore keyStoreInstance(String type) throws KeyStoreException {
        try {
            return KeyStore.getInstance(type, CryptoProviders.bouncyCastle());
        } catch (KeyStoreException exception) {
            return KeyStore.getInstance(type);
        }
    }

    private static boolean isPem(Path path) throws IOException {
        byte[] bytes = Files.readAllBytes(path);
        String prefix = new String(bytes, 0, Math.min(bytes.length, 4096), StandardCharsets.UTF_8);
        return prefix.contains("-----BEGIN");
    }

    private static Store loadPem(Path path, String description) throws IOException {
        try {
            String text = Files.readString(path, StandardCharsets.UTF_8);
            PemDocument document = new PemDocumentParser().parse(text);
            Set<TrustAnchor> anchors = new LinkedHashSet<>();
            for (CertificateEntry entry : document.getCertificates()) {
                anchors.add(new TrustAnchor(entry.getCertificate(), null));
            }
            if (anchors.isEmpty()) {
                throw new IOException("No certificates found in PEM trust store: " + path);
            }
            return new Store(description + " · PEM", path.toAbsolutePath().normalize().toString(), anchors);
        } catch (RuntimeException exception) {
            throw new IOException("Unable to parse PEM trust store: " + path, exception);
        }
    }

    private static Store fromKeyStore(KeyStore keyStore, String description, String type, String location)
            throws GeneralSecurityException {
        Set<TrustAnchor> anchors = new LinkedHashSet<>();
        List<String> aliases = new ArrayList<>();
        Enumeration<String> enumeration = keyStore.aliases();
        while (enumeration.hasMoreElements()) {
            aliases.add(enumeration.nextElement());
        }
        Collections.sort(aliases);
        for (String alias : aliases) {
            if (keyStore.isCertificateEntry(alias)
                    && keyStore.getCertificate(alias) instanceof X509Certificate certificate) {
                anchors.add(new TrustAnchor(certificate, null));
            }
        }
        if (anchors.isEmpty()) {
            throw new GeneralSecurityException("The selected trust store contains no trusted X.509 certificates");
        }
        return new Store(description + " · " + type, location, anchors);
    }
}
