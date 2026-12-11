package com.github.jfoboss.pemchain.model;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.pkcs.MacData;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.Pfx;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.GOST3411_2012_256Digest;
import org.bouncycastle.crypto.digests.GOST3411_2012_512Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA224Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.DESedeEngine;
import org.bouncycastle.crypto.generators.PKCS12ParametersGenerator;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.io.CipherInputStream;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.paddings.PKCS7Padding;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.operator.InputDecryptor;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.bc.BcDefaultDigestProvider;

import java.io.InputStream;
import java.security.MessageDigest;

/**
 * PKCS#12 files exported "without a password" really use the empty password. OpenSSL encodes it
 * differently from Bouncy Castle for the MAC, and Bouncy Castle refuses empty PBKDF2 passwords, so
 * these two cases are handled here with the lightweight API.
 */
final class EmptyPasswordPkcs12 {
    private EmptyPasswordPkcs12() {
    }

    /** Checks the MAC with both encodings of the empty password: two zero bytes and no bytes. */
    static boolean macMatches(Pfx pfx) {
        return macMatches(pfx, new byte[2]) || macMatches(pfx, new byte[0]);
    }

    private static boolean macMatches(Pfx pfx, byte[] password) {
        try {
            MacData macData = pfx.getMacData();
            Digest digest = BcDefaultDigestProvider.INSTANCE.get(macData.getMac().getAlgorithmId());
            PKCS12ParametersGenerator generator = new PKCS12ParametersGenerator(digest);
            generator.init(password, macData.getSalt(), macData.getIterationCount().intValue());
            KeyParameter key = (KeyParameter) generator.generateDerivedMacParameters(digest.getDigestSize() * 8);
            HMac mac = new HMac(digest);
            mac.init(key);
            byte[] data = ASN1OctetString.getInstance(pfx.getAuthSafe().getContent()).getOctets();
            mac.update(data, 0, data.length);
            byte[] result = new byte[mac.getMacSize()];
            mac.doFinal(result, 0);
            return MessageDigest.isEqual(result, macData.getMac().getDigest());
        } catch (Exception exception) {
            return false;
        }
    }

    /** Decrypts PBES2 (PBKDF2 + AES/3DES-CBC) content encrypted with the empty password. */
    static InputDecryptorProvider pbes2Decryptor() {
        return algorithm -> {
            if (!PKCSObjectIdentifiers.id_PBES2.equals(algorithm.getAlgorithm())) {
                throw new OperatorCreationException("not PBES2: " + algorithm.getAlgorithm());
            }
            PBES2Parameters parameters = PBES2Parameters.getInstance(algorithm.getParameters());
            PBKDF2Params kdf = PBKDF2Params.getInstance(parameters.getKeyDerivationFunc().getParameters());
            ASN1ObjectIdentifier cipherOid = parameters.getEncryptionScheme().getAlgorithm();
            byte[] iv = ASN1OctetString.getInstance(parameters.getEncryptionScheme().getParameters()).getOctets();
            BlockCipher engine;
            int keyLength;
            switch (cipherOid.getId()) {
                case "2.16.840.1.101.3.4.1.2" -> { engine = AESEngine.newInstance(); keyLength = 16; }
                case "2.16.840.1.101.3.4.1.22" -> { engine = AESEngine.newInstance(); keyLength = 24; }
                case "2.16.840.1.101.3.4.1.42" -> { engine = AESEngine.newInstance(); keyLength = 32; }
                case "1.2.840.113549.3.7" -> { engine = new DESedeEngine(); keyLength = 24; }
                default -> throw new OperatorCreationException("unsupported PBES2 cipher " + cipherOid);
            }
            if (kdf.getKeyLength() != null) {
                keyLength = kdf.getKeyLength().intValue();
            }
            PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(prf(kdf.getPrf()));
            generator.init(new byte[0], kdf.getSalt(), kdf.getIterationCount().intValue());
            KeyParameter key = (KeyParameter) generator.generateDerivedParameters(keyLength * 8);
            PaddedBufferedBlockCipher cipher = new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(engine),
                    new PKCS7Padding());
            cipher.init(false, new ParametersWithIV(key, iv));
            return new InputDecryptor() {
                @Override
                public AlgorithmIdentifier getAlgorithmIdentifier() {
                    return algorithm;
                }

                @Override
                public InputStream getInputStream(InputStream input) {
                    return new CipherInputStream(input, cipher);
                }
            };
        };
    }

    private static Digest prf(AlgorithmIdentifier prf) throws OperatorCreationException {
        return switch (prf.getAlgorithm().getId()) {
            case "1.2.840.113549.2.7" -> new SHA1Digest();
            case "1.2.840.113549.2.8" -> new SHA224Digest();
            case "1.2.840.113549.2.9" -> new SHA256Digest();
            case "1.2.840.113549.2.10" -> new SHA384Digest();
            case "1.2.840.113549.2.11" -> new SHA512Digest();
            case "1.2.643.7.1.1.4.1" -> new GOST3411_2012_256Digest();
            case "1.2.643.7.1.1.4.2" -> new GOST3411_2012_512Digest();
            default -> throw new OperatorCreationException("unsupported PBKDF2 PRF " + prf.getAlgorithm());
        };
    }
}
