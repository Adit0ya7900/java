package com.sluice.crypto;

/**
 * User-facing exception thrown when encryption or decryption cannot be completed.
 */
public class CryptoException extends Exception {
    public CryptoException(String message) {
        super(message);
    }

    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}
