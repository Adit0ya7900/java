# Sluice — AES, IDEA & RSA Encryption Tool

A clean, zero-dependency Java 21 desktop application for encrypting and decrypting text and files using **AES**, **IDEA**, and **RSA** with one-click algorithm switching.

## Features

- **One-Click Algorithm Switching**: Switch instantly between **AES** (256-bit, recommended), **IDEA** (128-bit classic block cipher, pure Java implementation), and **RSA** (2048-bit asymmetric hybrid RSA-OAEP + AES-256-GCM).
- **Simple & Accessible UI**:
  - Plain-English labels and live algorithm summary banner.
  - **Large Text** toggle (`A+`) for easier reading across the entire window.
  - **Compare Algorithms** guide explaining how AES, IDEA, and RSA differ.
  - **Show/Hide Key**, **Generate Strong Key**, **Generate RSA Key Pair**, and **Copy/Paste Key** helpers.
  - Quick **Load Sample**, **Paste**, **Clear**, **Use Result as Input**, and **Copy Result** buttons.
- **Text & File Modes**: Encrypt/decrypt pasted messages or files of any size (streamed safely without overwriting your original file).
- **Zero External Dependencies**: Runs on any JDK 17+ / JDK 21 installation using only the standard library.

## How to Run

```bash
./run.sh
```

Or compile and run manually:

```bash
mkdir -p out/main
javac -d out/main src/com/sluice/*.java src/com/sluice/crypto/*.java src/com/sluice/ui/*.java
java -cp out/main com.sluice.Main
```

## How to Run Tests

```bash
./test.sh
```

## Project Structure

- `src/com/sluice/Main.java` — Application entry point
- `src/com/sluice/crypto/CryptoAlgorithm.java` — Metadata for AES, IDEA, and RSA
- `src/com/sluice/crypto/IdeaCipher.java` — Pure Java IDEA block cipher (64-bit block, 128-bit key)
- `src/com/sluice/crypto/KeyDerivation.java` — PBKDF2-HMAC-SHA256 key derivation and readable key generator
- `src/com/sluice/crypto/RsaKeys.java` — 2048-bit RSA key pair generation and Base64/PEM parsing
- `src/com/sluice/crypto/CryptoService.java` — Unified encryption/decryption for text and files (CBC+PKCS#5 for AES/IDEA, hybrid RSA-OAEP+AES-256-GCM for RSA)
- `src/com/sluice/ui/` — Swing GUI (`SluiceFrame`, `AlgorithmSwitcherPanel`, `KeyPanel`, `TextCryptoPanel`, `FileCryptoPanel`, `AlgorithmGuideDialog`, `Theme`)
- `test/com/sluice/crypto/CryptoTestSuite.java` — IDEA test vectors, round-trip tests, file streaming, and error checks
