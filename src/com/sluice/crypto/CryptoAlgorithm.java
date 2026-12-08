package com.sluice.crypto;

/**
 * Supported symmetric encryption algorithms with user-friendly metadata.
 */
public enum CryptoAlgorithm {
    AES(
            (byte) 0x01,
            "AES",
            "AES — Advanced Encryption Standard",
            "Recommended · 256-bit key",
            "Fast, modern global standard used to secure banking, messaging, and files.",
            256,
            16
    ),
    IDEA(
            (byte) 0x02,
            "IDEA",
            "IDEA — International Data Encryption Algorithm",
            "Classic · 128-bit key",
            "Well-known 64-bit block cipher originally used in early PGP email security.",
            128,
            8
    ),
    DES(
            (byte) 0x03,
            "DES",
            "DES — Data Encryption Standard",
            "Legacy · 56-bit key",
            "Historic 1970s cipher kept for learning and compatibility; prefer AES for sensitive data.",
            56,
            8
    );

    private final byte id;
    private final String shortName;
    private final String fullName;
    private final String badge;
    private final String description;
    private final int keyBits;
    private final int blockBytes;

    CryptoAlgorithm(
            byte id,
            String shortName,
            String fullName,
            String badge,
            String description,
            int keyBits,
            int blockBytes
    ) {
        this.id = id;
        this.shortName = shortName;
        this.fullName = fullName;
        this.badge = badge;
        this.description = description;
        this.keyBits = keyBits;
        this.blockBytes = blockBytes;
    }

    public byte getId() {
        return id;
    }

    public String getShortName() {
        return shortName;
    }

    public String getFullName() {
        return fullName;
    }

    public String getBadge() {
        return badge;
    }

    public String getDescription() {
        return description;
    }

    public int getKeyBits() {
        return keyBits;
    }

    public int getBlockBytes() {
        return blockBytes;
    }

    public static CryptoAlgorithm fromId(byte id) {
        for (CryptoAlgorithm alg : values()) {
            if (alg.id == id) {
                return alg;
            }
        }
        return null;
    }
}
