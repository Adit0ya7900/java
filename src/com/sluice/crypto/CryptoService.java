package com.sluice.crypto;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;

/**
 * Unified encryption and decryption service supporting AES, IDEA, and DES.
 *
 * <p>Payload format:
 * {@code [4-byte magic "SLU1"] [1-byte algorithm id] [16-byte salt] [blockSize-byte IV] [CBC+PKCS5 ciphertext]}
 */
public final class CryptoService {
    private static final byte[] MAGIC = {'S', 'L', 'U', '1'};
    private static final int BUFFER_SIZE = 65_536;

    public String encryptText(CryptoAlgorithm algorithm, String plainText, char[] passphrase)
            throws CryptoException {
        if (plainText == null || plainText.isEmpty()) {
            throw new CryptoException("Please enter some text to encrypt.");
        }
        byte[] plainBytes = plainText.getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = encryptBytes(algorithm, plainBytes, passphrase);
        return Base64.getEncoder().encodeToString(encrypted);
    }

    public String decryptText(CryptoAlgorithm algorithm, String cipherBase64, char[] passphrase)
            throws CryptoException {
        if (cipherBase64 == null || cipherBase64.isBlank()) {
            throw new CryptoException("Please enter encrypted text to decrypt.");
        }
        byte[] cipherBytes;
        try {
            cipherBytes = Base64.getDecoder().decode(cipherBase64.trim());
        } catch (IllegalArgumentException e) {
            throw new CryptoException(
                    "The input is not valid encrypted text (expected Base64 created by Sluice).", e);
        }
        byte[] plainBytes = decryptBytes(algorithm, cipherBytes, passphrase);
        return new String(plainBytes, StandardCharsets.UTF_8);
    }

    public byte[] encryptBytes(CryptoAlgorithm algorithm, byte[] plainBytes, char[] passphrase)
            throws CryptoException {
        if (plainBytes == null) {
            throw new CryptoException("Input data cannot be null.");
        }
        ByteArrayInputStream in = new ByteArrayInputStream(plainBytes);
        ByteArrayOutputStream out = new ByteArrayOutputStream(plainBytes.length + 64);
        try {
            encryptStream(algorithm, in, out, passphrase);
        } catch (IOException e) {
            throw new CryptoException("Unexpected error while encrypting data.", e);
        }
        return out.toByteArray();
    }

    public byte[] decryptBytes(CryptoAlgorithm algorithm, byte[] cipherBytes, char[] passphrase)
            throws CryptoException {
        if (cipherBytes == null || cipherBytes.length == 0) {
            throw new CryptoException("Encrypted data is empty.");
        }
        ByteArrayInputStream in = new ByteArrayInputStream(cipherBytes);
        ByteArrayOutputStream out = new ByteArrayOutputStream(cipherBytes.length);
        try {
            decryptStream(algorithm, in, out, passphrase);
        } catch (IOException e) {
            throw new CryptoException("Unexpected error while decrypting data.", e);
        }
        return out.toByteArray();
    }

    public void encryptFile(CryptoAlgorithm algorithm, Path inputFile, Path outputFile, char[] passphrase)
            throws CryptoException {
        validateFilePaths(inputFile, outputFile);
        processFileAtomically(outputFile, out -> {
            try (InputStream in = new BufferedInputStream(Files.newInputStream(inputFile))) {
                encryptStream(algorithm, in, out, passphrase);
            }
        });
    }

    public void decryptFile(CryptoAlgorithm algorithm, Path inputFile, Path outputFile, char[] passphrase)
            throws CryptoException {
        validateFilePaths(inputFile, outputFile);
        processFileAtomically(outputFile, out -> {
            try (InputStream in = new BufferedInputStream(Files.newInputStream(inputFile))) {
                decryptStream(algorithm, in, out, passphrase);
            }
        });
    }

    private void encryptStream(CryptoAlgorithm algorithm, InputStream in, OutputStream out, char[] passphrase)
            throws CryptoException, IOException {
        if (algorithm == null) {
            throw new CryptoException("Please choose an encryption algorithm.");
        }
        byte[] salt = KeyDerivation.randomBytes(KeyDerivation.SALT_LENGTH);
        byte[] iv = KeyDerivation.randomBytes(algorithm.getBlockBytes());
        byte[] key = KeyDerivation.deriveKey(passphrase, salt, algorithm.getKeyBits());

        try {
            out.write(MAGIC);
            out.write(algorithm.getId());
            out.write(salt);
            out.write(iv);

            if (algorithm == CryptoAlgorithm.IDEA) {
                encryptIdeaCbc(in, out, key, iv);
            } else {
                processJceCbc(algorithm, Cipher.ENCRYPT_MODE, in, out, key, iv);
            }
            out.flush();
        } finally {
            KeyDerivation.wipe(key);
        }
    }

    private void decryptStream(CryptoAlgorithm expectedAlgorithm, InputStream in, OutputStream out, char[] passphrase)
            throws CryptoException, IOException {
        if (expectedAlgorithm == null) {
            throw new CryptoException("Please choose an encryption algorithm.");
        }

        byte[] magic = in.readNBytes(MAGIC.length);
        if (magic.length < MAGIC.length || !Arrays.equals(magic, MAGIC)) {
            throw new CryptoException(
                    "This data does not appear to be encrypted by Sluice (missing header).");
        }

        int algByte = in.read();
        if (algByte < 0) {
            throw new CryptoException("Encrypted data is truncated or corrupted.");
        }
        CryptoAlgorithm actualAlgorithm = CryptoAlgorithm.fromId((byte) algByte);
        if (actualAlgorithm == null) {
            throw new CryptoException("Unsupported or corrupted algorithm identifier in encrypted data.");
        }
        if (actualAlgorithm != expectedAlgorithm) {
            throw new CryptoException(
                    "This data was encrypted with " + actualAlgorithm.getShortName()
                            + ", not " + expectedAlgorithm.getShortName()
                            + ". Click " + actualAlgorithm.getShortName() + " above to decrypt it.");
        }

        byte[] salt = in.readNBytes(KeyDerivation.SALT_LENGTH);
        byte[] iv = in.readNBytes(actualAlgorithm.getBlockBytes());
        if (salt.length < KeyDerivation.SALT_LENGTH || iv.length < actualAlgorithm.getBlockBytes()) {
            throw new CryptoException("Encrypted data is incomplete or corrupted.");
        }

        byte[] key = KeyDerivation.deriveKey(passphrase, salt, actualAlgorithm.getKeyBits());
        try {
            if (actualAlgorithm == CryptoAlgorithm.IDEA) {
                decryptIdeaCbc(in, out, key, iv);
            } else {
                processJceCbc(actualAlgorithm, Cipher.DECRYPT_MODE, in, out, key, iv);
            }
            out.flush();
        } finally {
            KeyDerivation.wipe(key);
        }
    }

    private static void processJceCbc(
            CryptoAlgorithm algorithm,
            int mode,
            InputStream in,
            OutputStream out,
            byte[] key,
            byte[] iv
    ) throws CryptoException, IOException {
        String jceName = algorithm.getShortName();
        String transformation = jceName + "/CBC/PKCS5Padding";
        try {
            Cipher cipher = Cipher.getInstance(transformation);
            cipher.init(mode, new SecretKeySpec(key, jceName), new IvParameterSpec(iv));

            byte[] buffer = new byte[BUFFER_SIZE];
            int read;
            while ((read = in.read(buffer)) != -1) {
                byte[] chunk = cipher.update(buffer, 0, read);
                if (chunk != null && chunk.length > 0) {
                    out.write(chunk);
                }
            }
            byte[] finalBytes = cipher.doFinal();
            if (finalBytes != null && finalBytes.length > 0) {
                out.write(finalBytes);
            }
        } catch (BadPaddingException | IllegalBlockSizeException e) {
            throw new CryptoException(
                    "Incorrect secret key or corrupted data. Please double-check your key.", e);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Cipher error (" + algorithm.getShortName() + "): " + e.getMessage(), e);
        }
    }

    private static void encryptIdeaCbc(InputStream in, OutputStream out, byte[] key, byte[] iv)
            throws IOException {
        IdeaCipher idea = new IdeaCipher(key, true);
        byte[] prevBlock = Arrays.copyOf(iv, IdeaCipher.BLOCK_SIZE);
        byte[] block = new byte[IdeaCipher.BLOCK_SIZE];
        byte[] outBlock = new byte[IdeaCipher.BLOCK_SIZE];

        byte[] readBuf = new byte[BUFFER_SIZE];
        int pending = 0;
        int n;
        while ((n = in.read(readBuf)) != -1) {
            int offset = 0;
            while (offset < n) {
                int take = Math.min(IdeaCipher.BLOCK_SIZE - pending, n - offset);
                System.arraycopy(readBuf, offset, block, pending, take);
                pending += take;
                offset += take;
                if (pending == IdeaCipher.BLOCK_SIZE) {
                    xorInPlace(block, prevBlock);
                    idea.processBlock(block, 0, outBlock, 0);
                    out.write(outBlock);
                    System.arraycopy(outBlock, 0, prevBlock, 0, IdeaCipher.BLOCK_SIZE);
                    pending = 0;
                }
            }
        }

        // PKCS#5 padding: always add 1..8 bytes so block boundaries are unambiguous.
        int padLen = IdeaCipher.BLOCK_SIZE - pending;
        Arrays.fill(block, pending, IdeaCipher.BLOCK_SIZE, (byte) padLen);
        xorInPlace(block, prevBlock);
        idea.processBlock(block, 0, outBlock, 0);
        out.write(outBlock);
    }

    private static void decryptIdeaCbc(InputStream in, OutputStream out, byte[] key, byte[] iv)
            throws CryptoException, IOException {
        IdeaCipher idea = new IdeaCipher(key, false);
        byte[] prevBlock = Arrays.copyOf(iv, IdeaCipher.BLOCK_SIZE);
        byte[] currentBlock = new byte[IdeaCipher.BLOCK_SIZE];
        byte[] decrypted = new byte[IdeaCipher.BLOCK_SIZE];

        byte[] bufferedLast = null;
        int pending = 0;
        byte[] readBuf = new byte[BUFFER_SIZE];
        int n;

        while ((n = in.read(readBuf)) != -1) {
            int offset = 0;
            while (offset < n) {
                int take = Math.min(IdeaCipher.BLOCK_SIZE - pending, n - offset);
                System.arraycopy(readBuf, offset, currentBlock, pending, take);
                pending += take;
                offset += take;

                if (pending == IdeaCipher.BLOCK_SIZE) {
                    if (bufferedLast != null) {
                        out.write(bufferedLast);
                    }
                    idea.processBlock(currentBlock, 0, decrypted, 0);
                    xorInPlace(decrypted, prevBlock);
                    System.arraycopy(currentBlock, 0, prevBlock, 0, IdeaCipher.BLOCK_SIZE);
                    if (bufferedLast == null) {
                        bufferedLast = new byte[IdeaCipher.BLOCK_SIZE];
                    }
                    System.arraycopy(decrypted, 0, bufferedLast, 0, IdeaCipher.BLOCK_SIZE);
                    pending = 0;
                }
            }
        }

        if (pending != 0 || bufferedLast == null) {
            throw new CryptoException("Encrypted data is truncated or corrupted.");
        }

        int padLen = bufferedLast[IdeaCipher.BLOCK_SIZE - 1] & 0xFF;
        boolean validPadding = padLen >= 1 && padLen <= IdeaCipher.BLOCK_SIZE;
        if (validPadding) {
            for (int i = IdeaCipher.BLOCK_SIZE - padLen; i < IdeaCipher.BLOCK_SIZE; i++) {
                if ((bufferedLast[i] & 0xFF) != padLen) {
                    validPadding = false;
                    break;
                }
            }
        }
        if (!validPadding) {
            throw new CryptoException(
                    "Incorrect secret key or corrupted data. Please double-check your key.");
        }
        out.write(bufferedLast, 0, IdeaCipher.BLOCK_SIZE - padLen);
    }

    private static void xorInPlace(byte[] target, byte[] mask) {
        for (int i = 0; i < target.length; i++) {
            target[i] ^= mask[i];
        }
    }

    private static void validateFilePaths(Path inputFile, Path outputFile) throws CryptoException {
        if (inputFile == null || !Files.isRegularFile(inputFile)) {
            throw new CryptoException("Please choose an existing input file.");
        }
        if (outputFile == null) {
            throw new CryptoException("Please choose an output file location.");
        }
        if (inputFile.toAbsolutePath().normalize().equals(outputFile.toAbsolutePath().normalize())) {
            throw new CryptoException("Output file must be different from the input file.");
        }
    }

    @FunctionalInterface
    private interface StreamTask {
        void run(OutputStream out) throws CryptoException, IOException;
    }

    private static void processFileAtomically(Path outputFile, StreamTask task) throws CryptoException {
        Path parent = outputFile.toAbsolutePath().getParent();
        Path tempFile = null;
        try {
            if (parent != null) {
                Files.createDirectories(parent);
            }
            tempFile = Files.createTempFile(parent, ".sluice-", ".tmp");
            try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(tempFile))) {
                task.run(out);
            }
            Files.move(tempFile, outputFile, StandardCopyOption.REPLACE_EXISTING);
            tempFile = null;
        } catch (IOException e) {
            throw new CryptoException("File operation failed: " + e.getMessage(), e);
        } finally {
            if (tempFile != null) {
                try {
                    Files.deleteIfExists(tempFile);
                } catch (IOException ignored) {
                }
            }
        }
    }
}
