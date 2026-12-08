package com.sluice.crypto;

/**
 * Supported encryption algorithms with user-friendly metadata.
 */
public enum CryptoAlgorithm {
    AES(
            (byte) 0x01,
            "AES",
            "AES — Advanced Encryption Standard",
            "Recommended · 256-bit key",
            "Fast, modern global standard used to secure banking, messaging, and files.",
            256,
            16,
            false
    ),
    IDEA(
            (byte) 0x02,
            "IDEA",
            "IDEA — International Data Encryption Algorithm",
            "Classic · 128-bit key",
            "Well-known 64-bit block cipher originally used in early PGP email security.",
            128,
            8,
            false
    ),
    RSA(
            (byte) 0x04,
            "RSA",
            "RSA — Rivest–Shamir–Adleman",
            "Asymmetric · 2048-bit key",
            "Public-key standard: encrypt with a Public Key, decrypt only with the matching Private Key.",
            2048,
            0,
            true
    );

    private final byte id;
    private final String shortName;
    private final String fullName;
    private final String badge;
    private final String description;
    private final int keyBits;
    private final int blockBytes;
    private final boolean asymmetric;

    CryptoAlgorithm(
            byte id,
            String shortName,
            String fullName,
            String badge,
            String description,
            int keyBits,
            int blockBytes,
            boolean asymmetric
    ) {
        this.id = id;
        this.shortName = shortName;
        this.fullName = fullName;
        this.badge = badge;
        this.description = description;
        this.keyBits = keyBits;
        this.blockBytes = blockBytes;
        this.asymmetric = asymmetric;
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

    public boolean isAsymmetric() {
        return asymmetric;
    }

    public String getSpecSummary() {
        if (asymmetric) {
            return keyBits + "-bit key pair · Public & Private keys";
        }
        return keyBits + "-bit key · " + (blockBytes * 8) + "-bit block";
    }

    public String getModeSummary() {
        if (asymmetric) {
            return "Hybrid RSA-OAEP (SHA-256) + AES-256-GCM";
        }
        return "CBC with PKCS#5 padding";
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
