package com.sluice.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Generates, encodes, and parses RSA public/private keys (X.509 &amp; PKCS#8 Base64 or PEM).
 */
public final class RsaKeys {
    public static final int DEFAULT_KEY_BITS = 2048;
    public static final int MIN_KEY_BITS = 1024;

    private RsaKeys() {
    }

    public static KeyPair generateKeyPair() throws CryptoException {
        return generateKeyPair(DEFAULT_KEY_BITS);
    }

    public static KeyPair generateKeyPair(int keyBits) throws CryptoException {
        if (keyBits < MIN_KEY_BITS) {
            throw new CryptoException("RSA key size must be at least " + MIN_KEY_BITS + " bits.");
        }
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(keyBits);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Unable to generate RSA key pair: " + e.getMessage(), e);
        }
    }

    public static String encodePublicKey(PublicKey publicKey) {
        return Base64.getEncoder().encodeToString(publicKey.getEncoded());
    }

    public static String encodePrivateKey(PrivateKey privateKey) {
        return Base64.getEncoder().encodeToString(privateKey.getEncoded());
    }

    public static PublicKey parsePublicKey(char[] keyChars) throws CryptoException {
        if (keyChars == null || isBlank(keyChars)) {
            throw new CryptoException("Please enter an RSA Public Key (or click Generate RSA Key Pair).");
        }
        String raw = new String(keyChars);
        if (raw.contains("PRIVATE KEY")) {
            throw new CryptoException(
                    "That looks like an RSA Private Key. Encryption requires the recipient's Public Key.");
        }
        String normalized = normalizeKeyText(raw);
        byte[] der = decodeBase64Key(normalized, "Public");
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            PublicKey key = kf.generatePublic(new X509EncodedKeySpec(der));
            if (!(key instanceof RSAPublicKey rsaKey)
                    || rsaKey.getModulus().bitLength() < MIN_KEY_BITS) {
                throw new CryptoException(
                        "RSA Public Key must be at least " + MIN_KEY_BITS + " bits.");
            }
            return key;
        } catch (GeneralSecurityException e) {
            throw new CryptoException(
                    "Invalid RSA Public Key. Expected a Base64 or PEM X.509 public key.", e);
        } finally {
            KeyDerivation.wipe(der);
        }
    }

    public static PrivateKey parsePrivateKey(char[] keyChars) throws CryptoException {
        if (keyChars == null || isBlank(keyChars)) {
            throw new CryptoException("Please enter an RSA Private Key to decrypt.");
        }
        String raw = new String(keyChars);
        if (raw.contains("PUBLIC KEY")) {
            throw new CryptoException(
                    "That looks like an RSA Public Key. Decryption requires the matching RSA Private Key.");
        }
        String normalized = normalizeKeyText(raw);
        byte[] der = decodeBase64Key(normalized, "Private");
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            PrivateKey key = kf.generatePrivate(new PKCS8EncodedKeySpec(der));
            if (!(key instanceof RSAPrivateKey rsaKey)
                    || rsaKey.getModulus().bitLength() < MIN_KEY_BITS) {
                throw new CryptoException(
                        "RSA Private Key must be at least " + MIN_KEY_BITS + " bits.");
            }
            return key;
        } catch (GeneralSecurityException e) {
            throw new CryptoException(
                    "Invalid RSA Private Key. Expected a Base64 or PEM PKCS#8 private key.", e);
        } finally {
            KeyDerivation.wipe(der);
        }
    }

    private static boolean isBlank(char[] chars) {
        for (char c : chars) {
            if (!Character.isWhitespace(c)) {
                return false;
            }
        }
        return true;
    }

    private static String normalizeKeyText(String raw) {
        // Strip PEM header/footer lines (e.g. -----BEGIN PUBLIC KEY-----) and all whitespace.
        String withoutHeaders = raw.replaceAll("-----BEGIN[^-]*-----", "")
                .replaceAll("-----END[^-]*-----", "");
        return withoutHeaders.replaceAll("\\s+", "");
    }

    private static byte[] decodeBase64Key(String base64, String kind) throws CryptoException {
        if (base64.isEmpty()) {
            throw new CryptoException("RSA " + kind + " Key is empty.");
        }
        try {
            return Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException e) {
            throw new CryptoException(
                    "Invalid RSA " + kind + " Key (expected Base64 or PEM format).", e);
        }
    }
}
