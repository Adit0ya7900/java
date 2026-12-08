package com.sluice.crypto;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Derives fixed-length symmetric keys from user passphrases and generates readable random keys.
 */
public final class KeyDerivation {
    public static final int SALT_LENGTH = 16;
    private static final int ITERATIONS = 65_536;
    private static final String KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final SecureRandom RANDOM = new SecureRandom();

    private KeyDerivation() {
    }

    public static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    /**
     * Derives a key of {@code keyBits} bits from {@code passphrase} and {@code salt} using PBKDF2-HMAC-SHA256.
     */
    public static byte[] deriveKey(char[] passphrase, byte[] salt, int keyBits) throws CryptoException {
        if (passphrase == null || passphrase.length == 0) {
            throw new CryptoException("Please enter a secret key or passphrase first.");
        }
        // DES JCE SecretKey expects an 8-byte (64-bit) key where 56 bits are effective.
        int effectiveBits = (keyBits == 56) ? 64 : keyBits;
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, ITERATIONS, effectiveBits);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return factory.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Unable to derive encryption key: " + e.getMessage(), e);
        } finally {
            spec.clearPassword();
        }
    }

    /**
     * Generates an easy-to-read 16-character grouped secret key (e.g., {@code K7M9-P4R2-X8W3-N5Q6}).
     */
    public static String generateReadableKey() {
        StringBuilder sb = new StringBuilder(19);
        for (int group = 0; group < 4; group++) {
            if (group > 0) {
                sb.append('-');
            }
            for (int i = 0; i < 4; i++) {
                sb.append(KEY_ALPHABET.charAt(RANDOM.nextInt(KEY_ALPHABET.length())));
            }
        }
        return sb.toString();
    }

    public static void wipe(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
        }
    }
}
