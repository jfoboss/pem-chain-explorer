Synthetic test fixtures produced with OpenSSL 3 for one throw-away P-256 key and a self-signed
certificate for `fixture.example.test`. They are not used anywhere else.

- `openssl-empty-password.p12` — `openssl pkcs12 -export -passout pass:` (PBES2/AES-256 with the empty password).
- `openssl-legacy-secret.p12` — `openssl pkcs12 -export -legacy -passout pass:secret` (RC2-40 + 3DES, SHA-1 MAC).
