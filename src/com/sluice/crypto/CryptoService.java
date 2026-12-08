package com.sluice.crypto;

import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * Unified encryption and decryption service supporting AES, IDEA, and RSA.
 *
 * <p>Symmetric payload format (AES, IDEA):
 * {@code [4-byte magic "SLU1"] [1-byte algorithm id] [16-byte salt] [blockSize-byte IV] [CBC+PKCS5 ciphertext]}
 *
 * <p>Asymmetric hybrid payload format (RSA):
 * {@code [4-byte magic "SLU1"] [1-byte 0x04] [2-byte wrappedKeyLen] [RSA-OAEP wrapped AES-256 key] [12-byte nonce] [chunked AES-256-GCM]}
 */
public final class CryptoService {
    private static final byte[] MAGIC = {'S', 'L', 'U', '1'};
    private static final int BUFFER_SIZE = 65_536;
    private static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPPadding";
    private static final OAEPParameterSpec RSA_OAEP_SPEC = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int RSA_SESSION_KEY_BYTES = 32;
    private static final int GCM_NONCE_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_TAG_BYTES = 16;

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

    public String encryptText(String plainText, PublicKey publicKey) throws CryptoException {
        if (plainText == null || plainText.isEmpty()) {
            throw new CryptoException("Please enter some text to encrypt.");
        }
        byte[] encrypted = encryptBytes(plainText.getBytes(StandardCharsets.UTF_8), publicKey);
        return Base64.getEncoder().encodeToString(encrypted);
    }

    public String decryptText(String cipherBase64, PrivateKey privateKey) throws CryptoException {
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
        byte[] plainBytes = decryptBytes(cipherBytes, privateKey);
        return new String(plainBytes, StandardCharsets.UTF_8);
    }

    public byte[] encryptBytes(byte[] plainBytes, PublicKey publicKey) throws CryptoException {
        if (plainBytes == null) {
            throw new CryptoException("Input data cannot be null.");
        }
        if (publicKey == null) {
            throw new CryptoException("RSA Public Key cannot be null.");
        }
        ByteArrayInputStream in = new ByteArrayInputStream(plainBytes);
        ByteArrayOutputStream out = new ByteArrayOutputStream(plainBytes.length + 320);
        try {
            encryptRsaStream(in, out, publicKey);
        } catch (IOException e) {
            throw new CryptoException("Unexpected error while encrypting data.", e);
        }
        return out.toByteArray();
    }

    public byte[] decryptBytes(byte[] cipherBytes, PrivateKey privateKey) throws CryptoException {
        if (cipherBytes == null || cipherBytes.length == 0) {
            throw new CryptoException("Encrypted data is empty.");
        }
        if (privateKey == null) {
            throw new CryptoException("RSA Private Key cannot be null.");
        }
        ByteArrayInputStream in = new ByteArrayInputStream(cipherBytes);
        ByteArrayOutputStream out = new ByteArrayOutputStream(cipherBytes.length);
        try {
            CryptoAlgorithm actual = readHeaderAndVerifyAlgorithm(CryptoAlgorithm.RSA, in);
            if (actual != CryptoAlgorithm.RSA) {
                throw new CryptoException("Unexpected algorithm.");
            }
            decryptRsaStream(in, out, privateKey);
        } catch (IOException e) {
            throw new CryptoException("Unexpected error while decrypting data.", e);
        }
        return out.toByteArray();
    }

    public void encryptFile(Path inputFile, Path outputFile, PublicKey publicKey) throws CryptoException {
        if (publicKey == null) {
            throw new CryptoException("RSA Public Key cannot be null.");
        }
        validateFilePaths(inputFile, outputFile);
        processFileAtomically(outputFile, out -> {
            try (InputStream in = new BufferedInputStream(Files.newInputStream(inputFile))) {
                encryptRsaStream(in, out, publicKey);
            }
        });
    }

    public void decryptFile(Path inputFile, Path outputFile, PrivateKey privateKey) throws CryptoException {
        if (privateKey == null) {
            throw new CryptoException("RSA Private Key cannot be null.");
        }
        validateFilePaths(inputFile, outputFile);
        processFileAtomically(outputFile, out -> {
            try (InputStream in = new BufferedInputStream(Files.newInputStream(inputFile))) {
                readHeaderAndVerifyAlgorithm(CryptoAlgorithm.RSA, in);
                decryptRsaStream(in, out, privateKey);
            }
        });
    }

    private void encryptStream(CryptoAlgorithm algorithm, InputStream in, OutputStream out, char[] passphrase)
            throws CryptoException, IOException {
        if (algorithm == null) {
            throw new CryptoException("Please choose an encryption algorithm.");
        }
        if (algorithm == CryptoAlgorithm.RSA) {
            PublicKey publicKey = RsaKeys.parsePublicKey(passphrase);
            encryptRsaStream(in, out, publicKey);
            return;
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

        CryptoAlgorithm actualAlgorithm = readHeaderAndVerifyAlgorithm(expectedAlgorithm, in);

        if (actualAlgorithm == CryptoAlgorithm.RSA) {
            PrivateKey privateKey = RsaKeys.parsePrivateKey(passphrase);
            decryptRsaStream(in, out, privateKey);
            return;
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

    private static CryptoAlgorithm readHeaderAndVerifyAlgorithm(
            CryptoAlgorithm expectedAlgorithm,
            InputStream in
    ) throws CryptoException, IOException {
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
        return actualAlgorithm;
    }

    private static void encryptRsaStream(InputStream in, OutputStream out, PublicKey publicKey)
            throws CryptoException, IOException {
        byte[] sessionKey = KeyDerivation.randomBytes(RSA_SESSION_KEY_BYTES);
        byte[] baseNonce = KeyDerivation.randomBytes(GCM_NONCE_BYTES);
        byte[] buf = new byte[BUFFER_SIZE + 1];

        try {
            byte[] wrappedKey;
            try {
                Cipher rsaCipher = Cipher.getInstance(RSA_TRANSFORMATION);
                rsaCipher.init(Cipher.ENCRYPT_MODE, publicKey, RSA_OAEP_SPEC);
                wrappedKey = rsaCipher.doFinal(sessionKey);
            } catch (GeneralSecurityException e) {
                throw new CryptoException("RSA key encryption failed: " + e.getMessage(), e);
            }

            out.write(MAGIC);
            out.write(CryptoAlgorithm.RSA.getId());
            out.write((wrappedKey.length >>> 8) & 0xFF);
            out.write(wrappedKey.length & 0xFF);
            out.write(wrappedKey);
            out.write(baseNonce);

            SecretKeySpec aesSpec = new SecretKeySpec(sessionKey, "AES");
            int carry = 0;
            long chunkIndex = 0;
            while (true) {
                int filled = fillBuffer(in, buf, carry);
                boolean isFinal = filled <= BUFFER_SIZE;
                int plainLen = isFinal ? filled : BUFFER_SIZE;
                byte flags = isFinal ? (byte) 1 : (byte) 0;

                byte[] ct;
                try {
                    Cipher gcm = Cipher.getInstance(AES_GCM_TRANSFORMATION);
                    gcm.init(Cipher.ENCRYPT_MODE, aesSpec,
                            new GCMParameterSpec(GCM_TAG_BITS, deriveChunkNonce(baseNonce, chunkIndex)));
                    gcm.updateAAD(buildChunkAad(chunkIndex, flags));
                    ct = gcm.doFinal(buf, 0, plainLen);
                } catch (GeneralSecurityException e) {
                    throw new CryptoException("AES-GCM stream encryption error: " + e.getMessage(), e);
                }

                out.write(flags);
                writeIntBigEndian(out, ct.length);
                out.write(ct);

                if (isFinal) {
                    break;
                }
                buf[0] = buf[BUFFER_SIZE];
                carry = 1;
                chunkIndex++;
            }
            out.flush();
        } finally {
            KeyDerivation.wipe(sessionKey);
            KeyDerivation.wipe(buf);
        }
    }

    private static void decryptRsaStream(InputStream in, OutputStream out, PrivateKey privateKey)
            throws CryptoException, IOException {
        byte[] lenBytes = in.readNBytes(2);
        if (lenBytes.length < 2) {
            throw new CryptoException("Encrypted data is incomplete or corrupted.");
        }
        int wrappedLen = ((lenBytes[0] & 0xFF) << 8) | (lenBytes[1] & 0xFF);
        if (wrappedLen < 128 || wrappedLen > 1024) {
            throw new CryptoException("Corrupted RSA key header in encrypted data.");
        }

        byte[] wrappedKey = in.readNBytes(wrappedLen);
        byte[] baseNonce = in.readNBytes(GCM_NONCE_BYTES);
        if (wrappedKey.length < wrappedLen || baseNonce.length < GCM_NONCE_BYTES) {
            throw new CryptoException("Encrypted data is incomplete or corrupted.");
        }

        byte[] sessionKey = null;
        try {
            try {
                Cipher rsaCipher = Cipher.getInstance(RSA_TRANSFORMATION);
                rsaCipher.init(Cipher.DECRYPT_MODE, privateKey, RSA_OAEP_SPEC);
                sessionKey = rsaCipher.doFinal(wrappedKey);
            } catch (BadPaddingException | IllegalBlockSizeException e) {
                throw new CryptoException(
                        "Incorrect RSA private key or corrupted data. Please double-check your private key.", e);
            } catch (GeneralSecurityException e) {
                throw new CryptoException("RSA key decryption failed: " + e.getMessage(), e);
            }

            if (sessionKey.length != RSA_SESSION_KEY_BYTES) {
                throw new CryptoException("Corrupted session key inside RSA payload.");
            }

            SecretKeySpec aesSpec = new SecretKeySpec(sessionKey, "AES");
            long chunkIndex = 0;
            while (true) {
                int flagsInt = in.read();
                if (flagsInt < 0) {
                    throw new CryptoException("Encrypted data is truncated or corrupted.");
                }
                if (flagsInt != 0 && flagsInt != 1) {
                    throw new CryptoException("Encrypted data is corrupted (invalid chunk flag).");
                }
                byte flags = (byte) flagsInt;

                byte[] ctLenBytes = in.readNBytes(4);
                if (ctLenBytes.length < 4) {
                    throw new CryptoException("Encrypted data is truncated or corrupted.");
                }
                int ctLen = ByteBuffer.wrap(ctLenBytes).getInt();
                if (ctLen < GCM_TAG_BYTES || ctLen > BUFFER_SIZE + GCM_TAG_BYTES) {
                    throw new CryptoException("Encrypted data is corrupted (invalid chunk size).");
                }

                byte[] ct = in.readNBytes(ctLen);
                if (ct.length < ctLen) {
                    throw new CryptoException("Encrypted data is truncated or corrupted.");
                }

                byte[] pt;
                try {
                    Cipher gcm = Cipher.getInstance(AES_GCM_TRANSFORMATION);
                    gcm.init(Cipher.DECRYPT_MODE, aesSpec,
                            new GCMParameterSpec(GCM_TAG_BITS, deriveChunkNonce(baseNonce, chunkIndex)));
                    gcm.updateAAD(buildChunkAad(chunkIndex, flags));
                    pt = gcm.doFinal(ct);
                } catch (AEADBadTagException e) {
                    throw new CryptoException(
                            "Encrypted data is corrupted or tampered with (authentication failed).", e);
                } catch (GeneralSecurityException e) {
                    throw new CryptoException("AES-GCM stream decryption error: " + e.getMessage(), e);
                }

                if (pt.length > 0) {
                    out.write(pt);
                    KeyDerivation.wipe(pt);
                }

                if (flags == 1) {
                    if (in.read() != -1) {
                        throw new CryptoException("Encrypted data is corrupted (unexpected trailing data).");
                    }
                    break;
                }
                chunkIndex++;
            }
            out.flush();
        } finally {
            KeyDerivation.wipe(sessionKey);
        }
    }

    private static int fillBuffer(InputStream in, byte[] buf, int startOffset) throws IOException {
        int pos = startOffset;
        while (pos < buf.length) {
            int n = in.read(buf, pos, buf.length - pos);
            if (n == -1) {
                break;
            }
            pos += n;
        }
        return pos;
    }

    private static byte[] deriveChunkNonce(byte[] baseNonce, long chunkIndex) {
        byte[] nonce = Arrays.copyOf(baseNonce, GCM_NONCE_BYTES);
        for (int i = 0; i < 8; i++) {
            nonce[4 + i] ^= (byte) (chunkIndex >>> (56 - i * 8));
        }
        return nonce;
    }

    private static byte[] buildChunkAad(long chunkIndex, byte flags) {
        ByteBuffer aad = ByteBuffer.allocate(9);
        aad.putLong(chunkIndex);
        aad.put(flags);
        return aad.array();
    }

    private static void writeIntBigEndian(OutputStream out, int value) throws IOException {
        out.write((value >>> 24) & 0xFF);
        out.write((value >>> 16) & 0xFF);
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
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
