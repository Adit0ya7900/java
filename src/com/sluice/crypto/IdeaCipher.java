package com.sluice.crypto;

/**
 * Pure Java implementation of the IDEA (International Data Encryption Algorithm)
 * block cipher (64-bit block, 128-bit key, 8.5 rounds) as specified by Lai and Massey.
 */
public final class IdeaCipher {
    public static final int BLOCK_SIZE = 8;
    public static final int KEY_SIZE = 16;
    private static final int NUM_ROUNDS = 8;
    private static final int SUBKEY_COUNT = 52;

    private final int[] subKeys;

    /**
     * Creates an IDEA cipher instance configured for encryption or decryption.
     *
     * @param key     16-byte (128-bit) secret key
     * @param encrypt true for encryption, false for decryption
     */
    public IdeaCipher(byte[] key, boolean encrypt) {
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException("IDEA requires a 16-byte (128-bit) key.");
        }
        int[] encKeys = expandEncryptionKeys(key);
        this.subKeys = encrypt ? encKeys : invertToDecryptionKeys(encKeys);
    }

    /**
     * Transforms a single 8-byte block from {@code in[inOff..inOff+7]} into {@code out[outOff..outOff+7]}.
     */
    public void processBlock(byte[] in, int inOff, byte[] out, int outOff) {
        int x1 = ((in[inOff] & 0xFF) << 8) | (in[inOff + 1] & 0xFF);
        int x2 = ((in[inOff + 2] & 0xFF) << 8) | (in[inOff + 3] & 0xFF);
        int x3 = ((in[inOff + 4] & 0xFF) << 8) | (in[inOff + 5] & 0xFF);
        int x4 = ((in[inOff + 6] & 0xFF) << 8) | (in[inOff + 7] & 0xFF);

        int k = 0;
        for (int round = 0; round < NUM_ROUNDS; round++) {
            x1 = mulMod(x1, subKeys[k++]);
            x2 = addMod(x2, subKeys[k++]);
            x3 = addMod(x3, subKeys[k++]);
            x4 = mulMod(x4, subKeys[k++]);

            int t0 = x1 ^ x3;
            int t1 = x2 ^ x4;

            t0 = mulMod(t0, subKeys[k++]);
            t1 = addMod(t1, t0);
            t1 = mulMod(t1, subKeys[k++]);
            t0 = addMod(t0, t1);

            x1 ^= t1;
            x4 ^= t0;
            int oldX2 = x2;
            x2 = x3 ^ t1;
            x3 = oldX2 ^ t0;
        }

        // Output transformation undoes the final middle swap (uses x3, x2 in reverse).
        int y1 = mulMod(x1, subKeys[k++]);
        int y2 = addMod(x3, subKeys[k++]);
        int y3 = addMod(x2, subKeys[k++]);
        int y4 = mulMod(x4, subKeys[k]);

        out[outOff] = (byte) (y1 >>> 8);
        out[outOff + 1] = (byte) y1;
        out[outOff + 2] = (byte) (y2 >>> 8);
        out[outOff + 3] = (byte) y2;
        out[outOff + 4] = (byte) (y3 >>> 8);
        out[outOff + 5] = (byte) y3;
        out[outOff + 6] = (byte) (y4 >>> 8);
        out[outOff + 7] = (byte) y4;
    }

    private static int[] expandEncryptionKeys(byte[] key) {
        int[] keys = new int[SUBKEY_COUNT];
        for (int i = 0; i < 8; i++) {
            keys[i] = ((key[2 * i] & 0xFF) << 8) | (key[2 * i + 1] & 0xFF);
        }
        // Each subsequent group of 8 subkeys comes from rotating the 128-bit block left by 25 bits.
        for (int i = 8; i < SUBKEY_COUNT; i++) {
            int mod = i & 7;
            if (mod < 6) {
                keys[i] = ((keys[i - 7] << 9) | (keys[i - 6] >>> 7)) & 0xFFFF;
            } else if (mod == 6) {
                keys[i] = ((keys[i - 7] << 9) | (keys[i - 14] >>> 7)) & 0xFFFF;
            } else {
                keys[i] = ((keys[i - 15] << 9) | (keys[i - 14] >>> 7)) & 0xFFFF;
            }
        }
        return keys;
    }

    private static int[] invertToDecryptionKeys(int[] enc) {
        int[] dec = new int[SUBKEY_COUNT];
        int e = SUBKEY_COUNT;
        int d = 0;

        dec[d++] = mulInv(enc[e - 4]);
        dec[d++] = addInv(enc[e - 3]);
        dec[d++] = addInv(enc[e - 2]);
        dec[d++] = mulInv(enc[e - 1]);
        e -= 4;

        for (int round = 1; round < NUM_ROUNDS; round++) {
            dec[d++] = enc[e - 2];
            dec[d++] = enc[e - 1];
            e -= 2;

            dec[d++] = mulInv(enc[e - 4]);
            // Middle two additive keys are swapped for rounds 1..7.
            dec[d++] = addInv(enc[e - 2]);
            dec[d++] = addInv(enc[e - 3]);
            dec[d++] = mulInv(enc[e - 1]);
            e -= 4;
        }

        dec[d++] = enc[e - 2];
        dec[d++] = enc[e - 1];
        e -= 2;

        dec[d++] = mulInv(enc[e - 4]);
        dec[d++] = addInv(enc[e - 3]);
        dec[d++] = addInv(enc[e - 2]);
        dec[d] = mulInv(enc[e - 1]);
        return dec;
    }

    private static int addMod(int a, int b) {
        return (a + b) & 0xFFFF;
    }

    private static int addInv(int a) {
        return (0x10000 - a) & 0xFFFF;
    }

    /**
     * Multiplication modulo 65537 (2^16 + 1), where 0 represents 65536.
     */
    private static int mulMod(int a, int b) {
        long la = (a == 0) ? 0x10000L : (a & 0xFFFFL);
        long lb = (b == 0) ? 0x10000L : (b & 0xFFFFL);
        long prod = (la * lb) % 0x10001L;
        return (prod == 0x10000L) ? 0 : (int) prod;
    }

    /**
     * Multiplicative inverse modulo 65537 using the Extended Euclidean Algorithm.
     */
    private static int mulInv(int a) {
        int val = (a == 0) ? 0x10000 : (a & 0xFFFF);
        int t0 = 0;
        int t1 = 1;
        int r0 = 0x10001;
        int r1 = val;

        while (r1 != 0) {
            int q = r0 / r1;
            int r2 = r0 - q * r1;
            r0 = r1;
            r1 = r2;
            int t2 = t0 - q * t1;
            t0 = t1;
            t1 = t2;
        }
        if (t0 < 0) {
            t0 += 0x10001;
        }
        return (t0 == 0x10000) ? 0 : t0;
    }
}
