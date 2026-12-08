package com.sluice.crypto;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Self-contained verification suite for IDEA test vectors, AES/IDEA/RSA round-trips,
 * file streaming, RSA key parsing, and error handling.
 */
public final class CryptoTestSuite {
    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        KeyPair rsaPair = RsaKeys.generateKeyPair();

        testIdeaOfficialVectors();
        testIdeaZeroAllCases();
        testTextRoundTripsAllAlgorithms(rsaPair);
        testByteBoundariesAllAlgorithms(rsaPair);
        testLargeStreamingRoundTrip(rsaPair);
        testFileEncryptionAndAtomicFailure(rsaPair);
        testWrongKeyAndAlgorithmMismatch(rsaPair);
        testRsaSpecificBehavior(rsaPair);
        testDesRemoved();
        testReadableKeyGeneration();

        System.out.println("ALL " + passed + " TESTS PASSED.");
    }

    private static void testIdeaOfficialVectors() {
        // Vector 1 (standard Lai & Massey IDEA test vector):
        // Key:       0001 0002 0003 0004 0005 0006 0007 0008
        // Plaintext: 0000 0001 0002 0003
        // Cipher:    11FB ED2B 0198 6DE5
        verifyIdeaVector(
                "00010002000300040005000600070008",
                "0000000100020003",
                "11FBED2B01986DE5"
        );

        // Vector 2 (all-zero key & plaintext):
        // Key:       0000 0000 0000 0000 0000 0000 0000 0000
        // Plaintext: 0000 0000 0000 0000
        // Cipher:    0001 0001 0000 0000
        verifyIdeaVector(
                "00000000000000000000000000000000",
                "0000000000000000",
                "0001000100000000"
        );

        // Vector 3 (high-bit / 0x0000->65536 modular math exercise):
        // Key:       0001 0002 0003 0004 0005 0006 0007 0008
        // Plaintext: FFFF FFFE FFFD FFFC
        // Let's also verify Vector with key 9999...:
        // Standard vector: Key 78787878... or test round-trip for 0xFFFF blocks
        byte[] key = hexToBytes("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
        byte[] plain = hexToBytes("FFFFFFFFFFFFFFFF");
        byte[] out = new byte[8];
        byte[] back = new byte[8];
        new IdeaCipher(key, true).processBlock(plain, 0, out, 0);
        new IdeaCipher(key, false).processBlock(out, 0, back, 0);
        assertBytesEquals(plain, back, "IDEA all-0xFF block round-trip");
        passed++;
    }

    private static void testIdeaZeroAllCases() {
        SecureRandom rng = new SecureRandom(new byte[]{42});
        for (int i = 0; i < 200; i++) {
            byte[] key = new byte[16];
            byte[] plain = new byte[8];
            rng.nextBytes(key);
            rng.nextBytes(plain);
            byte[] enc = new byte[8];
            byte[] dec = new byte[8];
            new IdeaCipher(key, true).processBlock(plain, 0, enc, 0);
            new IdeaCipher(key, false).processBlock(enc, 0, dec, 0);
            assertBytesEquals(plain, dec, "IDEA random block #" + i);
        }
        passed++;
    }

    private static void verifyIdeaVector(String keyHex, String plainHex, String expectedCipherHex) {
        byte[] key = hexToBytes(keyHex);
        byte[] plain = hexToBytes(plainHex);
        byte[] expected = hexToBytes(expectedCipherHex);

        byte[] actualCipher = new byte[8];
        new IdeaCipher(key, true).processBlock(plain, 0, actualCipher, 0);
        assertBytesEquals(expected, actualCipher, "IDEA encrypt vector " + expectedCipherHex);

        byte[] actualPlain = new byte[8];
        new IdeaCipher(key, false).processBlock(actualCipher, 0, actualPlain, 0);
        assertBytesEquals(plain, actualPlain, "IDEA decrypt vector " + expectedCipherHex);
        passed++;
    }

    private static void testTextRoundTripsAllAlgorithms(KeyPair rsaPair) throws Exception {
        CryptoService service = new CryptoService();
        String[] samples = {
                "a",
                "Hello, World!",
                "12345678",
                "1234567890123456",
                "Unicode test: नमस्ते · café · 🔐🚀"
        };
        char[] symmetricKey = "my-secret-passphrase!".toCharArray();
        char[] rsaPub = RsaKeys.encodePublicKey(rsaPair.getPublic()).toCharArray();
        char[] rsaPriv = RsaKeys.encodePrivateKey(rsaPair.getPrivate()).toCharArray();

        for (CryptoAlgorithm alg : CryptoAlgorithm.values()) {
            char[] encKey = alg.isAsymmetric() ? rsaPub : symmetricKey;
            char[] decKey = alg.isAsymmetric() ? rsaPriv : symmetricKey;
            for (String sample : samples) {
                String encrypted = service.encryptText(alg, sample, encKey);
                assertTrue(!encrypted.equals(sample), alg + " ciphertext must differ from plaintext");
                String decrypted = service.decryptText(alg, encrypted, decKey);
                assertEquals(sample, decrypted, alg + " text round-trip");
            }
        }
        passed++;
    }

    private static void testByteBoundariesAllAlgorithms(KeyPair rsaPair) throws Exception {
        CryptoService service = new CryptoService();
        int[] lengths = {0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 1023, 65_535, 65_536, 65_537};
        char[] symmetricKey = "boundary-key".toCharArray();
        char[] rsaPub = RsaKeys.encodePublicKey(rsaPair.getPublic()).toCharArray();
        char[] rsaPriv = RsaKeys.encodePrivateKey(rsaPair.getPrivate()).toCharArray();
        SecureRandom rng = new SecureRandom(new byte[]{7});

        for (CryptoAlgorithm alg : CryptoAlgorithm.values()) {
            char[] encKey = alg.isAsymmetric() ? rsaPub : symmetricKey;
            char[] decKey = alg.isAsymmetric() ? rsaPriv : symmetricKey;
            for (int len : lengths) {
                byte[] input = new byte[len];
                rng.nextBytes(input);
                byte[] encrypted = service.encryptBytes(alg, input, encKey);
                byte[] decrypted = service.decryptBytes(alg, encrypted, decKey);
                assertBytesEquals(input, decrypted, alg + " bytes len=" + len);
            }
        }
        passed++;
    }

    private static void testLargeStreamingRoundTrip(KeyPair rsaPair) throws Exception {
        CryptoService service = new CryptoService();
        byte[] large = new byte[150_000]; // Spans multiple 64KB buffers
        new SecureRandom(new byte[]{99}).nextBytes(large);
        char[] symmetricKey = "stream-key-123".toCharArray();
        char[] rsaPub = RsaKeys.encodePublicKey(rsaPair.getPublic()).toCharArray();
        char[] rsaPriv = RsaKeys.encodePrivateKey(rsaPair.getPrivate()).toCharArray();

        for (CryptoAlgorithm alg : CryptoAlgorithm.values()) {
            char[] encKey = alg.isAsymmetric() ? rsaPub : symmetricKey;
            char[] decKey = alg.isAsymmetric() ? rsaPriv : symmetricKey;
            byte[] encrypted = service.encryptBytes(alg, large, encKey);
            byte[] decrypted = service.decryptBytes(alg, encrypted, decKey);
            assertBytesEquals(large, decrypted, alg + " large stream round-trip");
        }
        passed++;
    }

    private static void testFileEncryptionAndAtomicFailure(KeyPair rsaPair) throws Exception {
        CryptoService service = new CryptoService();
        KeyPair wrongRsaPair = RsaKeys.generateKeyPair();
        char[] symmetricKey = "file-key".toCharArray();
        char[] wrongSymmetricKey = "wrong-key".toCharArray();
        char[] rsaPub = RsaKeys.encodePublicKey(rsaPair.getPublic()).toCharArray();
        char[] rsaPriv = RsaKeys.encodePrivateKey(rsaPair.getPrivate()).toCharArray();
        char[] wrongRsaPriv = RsaKeys.encodePrivateKey(wrongRsaPair.getPrivate()).toCharArray();

        Path dir = Files.createTempDirectory("sluice-test");
        try {
            Path src = dir.resolve("notes.txt");
            byte[] original = "Confidential notes across\nmultiple lines.\n".getBytes(StandardCharsets.UTF_8);
            Files.write(src, original);

            for (CryptoAlgorithm alg : CryptoAlgorithm.values()) {
                Path enc = dir.resolve("notes." + alg.getShortName() + ".enc");
                Path dec = dir.resolve("notes." + alg.getShortName() + ".dec");
                char[] encKey = alg.isAsymmetric() ? rsaPub : symmetricKey;
                char[] decKey = alg.isAsymmetric() ? rsaPriv : symmetricKey;
                char[] wrongDecKey = alg.isAsymmetric() ? wrongRsaPriv : wrongSymmetricKey;

                service.encryptFile(alg, src, enc, encKey);
                assertTrue(Files.exists(enc), "Encrypted file created for " + alg);

                service.decryptFile(alg, enc, dec, decKey);
                assertBytesEquals(original, Files.readAllBytes(dec), "File round-trip for " + alg);

                Path badOut = dir.resolve("should-not-exist." + alg.getShortName());
                assertThrows(CryptoException.class,
                        () -> service.decryptFile(alg, enc, badOut, wrongDecKey),
                        "Wrong key must fail for " + alg);
                assertTrue(!Files.exists(badOut), "Failed decryption must not leave partial output");
            }
        } finally {
            try (var stream = Files.walk(dir)) {
                stream.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                    try {
                        Files.deleteIfExists(p);
                    } catch (Exception ignored) {
                    }
                });
            }
        }
        passed++;
    }

    private static void testWrongKeyAndAlgorithmMismatch(KeyPair rsaPair) throws Exception {
        CryptoService service = new CryptoService();
        String encryptedWithAes = service.encryptText(
                CryptoAlgorithm.AES, "Secret payload", "good-key".toCharArray());
        char[] rsaPub = RsaKeys.encodePublicKey(rsaPair.getPublic()).toCharArray();
        char[] rsaPriv = RsaKeys.encodePrivateKey(rsaPair.getPrivate()).toCharArray();
        String encryptedWithRsa = service.encryptText(
                CryptoAlgorithm.RSA, "Secret RSA payload", rsaPub);

        CryptoException mismatch = assertThrows(CryptoException.class,
                () -> service.decryptText(CryptoAlgorithm.RSA, encryptedWithAes, rsaPriv),
                "Decrypting AES with RSA must fail clearly");
        assertTrue(mismatch.getMessage().contains("AES") && mismatch.getMessage().contains("RSA"),
                "Mismatch error should name both algorithms: " + mismatch.getMessage());

        CryptoException reverseMismatch = assertThrows(CryptoException.class,
                () -> service.decryptText(CryptoAlgorithm.AES, encryptedWithRsa, "good-key".toCharArray()),
                "Decrypting RSA with AES must fail clearly");
        assertTrue(reverseMismatch.getMessage().contains("RSA") && reverseMismatch.getMessage().contains("AES"),
                "Reverse mismatch error should name both algorithms: " + reverseMismatch.getMessage());

        assertThrows(CryptoException.class,
                () -> service.decryptText(CryptoAlgorithm.AES, encryptedWithAes, "bad-key".toCharArray()),
                "Wrong passphrase must fail");

        assertThrows(CryptoException.class,
                () -> service.encryptText(CryptoAlgorithm.AES, "hello", new char[0]),
                "Empty key must fail");

        assertThrows(CryptoException.class,
                () -> service.decryptText(CryptoAlgorithm.IDEA, "not-base64!!!", "key".toCharArray()),
                "Invalid Base64 must fail");
        passed++;
    }

    private static void testRsaSpecificBehavior(KeyPair rsaPair) throws Exception {
        CryptoService service = new CryptoService();
        String secret = "RSA hybrid encryption test with UTF-8: π ≈ 3.14159";

        // Typed PublicKey / PrivateKey overloads
        String cipher = service.encryptText(secret, rsaPair.getPublic());
        assertEquals(secret, service.decryptText(cipher, rsaPair.getPrivate()), "Typed RSA text round-trip");

        // PEM-wrapped public & private keys with newlines
        String pubBase64 = RsaKeys.encodePublicKey(rsaPair.getPublic());
        String privBase64 = RsaKeys.encodePrivateKey(rsaPair.getPrivate());
        String pubPem = "-----BEGIN PUBLIC KEY-----\n"
                + pubBase64.replaceAll("(.{64})", "$1\n")
                + "\n-----END PUBLIC KEY-----";
        String privPem = "-----BEGIN PRIVATE KEY-----\n"
                + privBase64.replaceAll("(.{64})", "$1\n")
                + "\n-----END PRIVATE KEY-----";

        String pemCipher = service.encryptText(CryptoAlgorithm.RSA, secret, pubPem.toCharArray());
        assertEquals(secret, service.decryptText(CryptoAlgorithm.RSA, pemCipher, privPem.toCharArray()),
                "PEM key round-trip");

        // Swapped keys should fail with clear guidance
        assertThrows(CryptoException.class,
                () -> service.encryptText(CryptoAlgorithm.RSA, secret, privPem.toCharArray()),
                "Encrypting with Private Key PEM must fail");
        assertThrows(CryptoException.class,
                () -> service.decryptText(CryptoAlgorithm.RSA, pemCipher, pubPem.toCharArray()),
                "Decrypting with Public Key PEM must fail");

        // Tampering with RSA payload must fail GCM tag verification
        byte[] raw = java.util.Base64.getDecoder().decode(pemCipher);
        raw[raw.length - 5] ^= 0x01;
        assertThrows(CryptoException.class,
                () -> service.decryptBytes(raw, rsaPair.getPrivate()),
                "Tampered RSA ciphertext must fail authentication");
        passed++;
    }

    private static void testDesRemoved() {
        assertEquals(3, CryptoAlgorithm.values().length, "Exactly 3 algorithms supported");
        assertTrue(CryptoAlgorithm.fromId((byte) 0x03) == null, "Legacy DES ID 0x03 must not resolve");
        for (CryptoAlgorithm alg : CryptoAlgorithm.values()) {
            assertTrue(!"DES".equals(alg.getShortName()), "DES must be removed");
        }
        passed++;
    }

    private static void testReadableKeyGeneration() {
        String k1 = KeyDerivation.generateReadableKey();
        String k2 = KeyDerivation.generateReadableKey();
        assertTrue(k1.length() == 19 && k1.chars().filter(c -> c == '-').count() == 3,
                "Generated key format: " + k1);
        assertTrue(!k1.equals(k2), "Generated keys should differ");
        passed++;
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) Integer.parseInt(hex.substring(i, i + 2), 16);
        }
        return out;
    }

    private static void assertBytesEquals(byte[] expected, byte[] actual, String label) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(label + " mismatch: expected "
                    + bytesToHex(expected) + " but got " + bytesToHex(actual));
        }
    }

    private static void assertEquals(Object expected, Object actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected '" + expected + "' but got '" + actual + "'");
        }
    }

    private static void assertTrue(boolean cond, String label) {
        if (!cond) {
            throw new AssertionError("Assertion failed: " + label);
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static <T extends Throwable> T assertThrows(Class<T> type, ThrowingRunnable r, String label) {
        try {
            r.run();
        } catch (Throwable t) {
            if (type.isInstance(t)) {
                return type.cast(t);
            }
            throw new AssertionError(label + ": expected " + type.getSimpleName() + " but got " + t, t);
        }
        throw new AssertionError(label + ": expected " + type.getSimpleName() + " to be thrown");
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }
}
