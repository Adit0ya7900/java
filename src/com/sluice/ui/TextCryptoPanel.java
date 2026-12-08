package com.sluice.ui;

import com.sluice.crypto.CryptoAlgorithm;
import com.sluice.crypto.CryptoException;
import com.sluice.crypto.CryptoService;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.util.Arrays;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Simple text encryption & decryption workspace with Sample, Paste, Clear, Swap, and Copy helpers.
 */
public final class TextCryptoPanel extends JPanel {
    private static final String SAMPLE_TEXT =
            "Hello! This secret message can be encrypted with AES, IDEA, or RSA in one click.";

    private final CryptoService cryptoService;
    private final Supplier<CryptoAlgorithm> algorithmSupplier;
    private final Function<Boolean, char[]> keySupplier;
    private final BiConsumer<String, Boolean> statusReporter;

    private final JTextArea inputArea = new JTextArea(5, 40);
    private final JTextArea outputArea = new JTextArea(5, 40);
    private final JButton encryptBtn;
    private final JButton decryptBtn;

    public TextCryptoPanel(
            CryptoService cryptoService,
            Supplier<CryptoAlgorithm> algorithmSupplier,
            Function<Boolean, char[]> keySupplier,
            BiConsumer<String, Boolean> statusReporter
    ) {
        this.cryptoService = cryptoService;
        this.algorithmSupplier = algorithmSupplier;
        this.keySupplier = keySupplier;
        this.statusReporter = statusReporter;

        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setOpaque(false);
        setBorder(BorderFactory.createEmptyBorder(10, 0, 0, 0));

        inputArea.putClientProperty("fontRole", "mono");
        Theme.setAccessible(inputArea, "Input Text", "Enter plain text to encrypt or encrypted text to decrypt");

        outputArea.putClientProperty("fontRole", "mono");
        outputArea.setEditable(false);
        Theme.setAccessible(outputArea, "Result Text", "Encrypted or decrypted output appears here");

        add(buildInputCard());
        add(Box.createVerticalStrut(10));

        encryptBtn = Theme.createActionButton(
                "Encrypt Text", Theme.ACCENT_PRIMARY, Theme.ACCENT_PRIMARY_HOVER, Color.WHITE);
        encryptBtn.putClientProperty("fontRole", "bold");
        encryptBtn.setToolTipText("Encrypt the input text using the selected algorithm and secret key");
        encryptBtn.addActionListener(e -> runTextCrypto(true));

        decryptBtn = Theme.createActionButton(
                "Decrypt Text", Theme.ACCENT_TEAL, Theme.ACCENT_TEAL_HOVER, Color.WHITE);
        decryptBtn.putClientProperty("fontRole", "bold");
        decryptBtn.setToolTipText("Decrypt the input text using the selected algorithm and secret key");
        decryptBtn.addActionListener(e -> runTextCrypto(false));

        JButton swapBtn = Theme.createOutlineButton("Use Result as Input");
        swapBtn.setToolTipText("Move the Result text up into Input Text so you can decrypt or re-encrypt it");
        swapBtn.addActionListener(e -> swapOutputToInput());

        JPanel actionBar = new JPanel(new FlowLayout(FlowLayout.CENTER, 12, 2));
        actionBar.setOpaque(false);
        actionBar.add(encryptBtn);
        actionBar.add(decryptBtn);
        actionBar.add(swapBtn);
        add(actionBar);

        add(Box.createVerticalStrut(10));
        add(buildOutputCard());
    }

    private JPanel buildInputCard() {
        JPanel card = Theme.createCardPanel();
        card.setLayout(new BorderLayout(0, 8));

        JPanel header = new JPanel(new BorderLayout(8, 0));
        header.setOpaque(false);

        JLabel title = new JLabel("3. Input Text (Plain Message or Encrypted Text)");
        title.putClientProperty("fontRole", "heading");
        title.setForeground(Theme.TEXT_PRIMARY);

        JPanel quickBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        quickBtns.setOpaque(false);

        JButton sampleBtn = Theme.createOutlineButton("Load Sample");
        sampleBtn.setToolTipText("Insert sample text so you can try encrypting right away");
        sampleBtn.addActionListener(e -> {
            inputArea.setText(SAMPLE_TEXT);
            statusReporter.accept("Loaded sample text. Enter a key and click Encrypt Text.", false);
        });

        JButton pasteBtn = Theme.createOutlineButton("Paste");
        pasteBtn.setToolTipText("Paste text from your clipboard");
        pasteBtn.addActionListener(e -> pasteFromClipboard());

        JButton clearBtn = Theme.createOutlineButton("Clear");
        clearBtn.setToolTipText("Clear both Input and Result boxes");
        clearBtn.addActionListener(e -> {
            inputArea.setText("");
            outputArea.setText("");
            statusReporter.accept("Cleared text boxes.", false);
        });

        quickBtns.add(sampleBtn);
        quickBtns.add(pasteBtn);
        quickBtns.add(clearBtn);

        header.add(title, BorderLayout.WEST);
        header.add(quickBtns, BorderLayout.EAST);

        card.add(header, BorderLayout.NORTH);
        card.add(Theme.wrapTextArea(inputArea), BorderLayout.CENTER);
        return card;
    }

    private JPanel buildOutputCard() {
        JPanel card = Theme.createCardPanel();
        card.setLayout(new BorderLayout(0, 8));

        JPanel header = new JPanel(new BorderLayout(8, 0));
        header.setOpaque(false);

        JLabel title = new JLabel("Result");
        title.putClientProperty("fontRole", "heading");
        title.setForeground(Theme.TEXT_PRIMARY);

        JButton copyBtn = Theme.createOutlineButton("Copy Result");
        copyBtn.setToolTipText("Copy the result text to your clipboard");
        copyBtn.addActionListener(e -> copyOutputToClipboard());

        header.add(title, BorderLayout.WEST);
        header.add(copyBtn, BorderLayout.EAST);

        card.add(header, BorderLayout.NORTH);
        card.add(Theme.wrapTextArea(outputArea), BorderLayout.CENTER);
        return card;
    }

    private void runTextCrypto(boolean encrypt) {
        CryptoAlgorithm alg = algorithmSupplier.get();
        String input = inputArea.getText();
        char[] passphrase = keySupplier.apply(encrypt);

        setBusy(true);
        statusReporter.accept((encrypt ? "Encrypting" : "Decrypting") + " with " + alg.getShortName() + "...", false);

        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() throws Exception {
                try {
                    return encrypt
                            ? cryptoService.encryptText(alg, input, passphrase)
                            : cryptoService.decryptText(alg, input, passphrase);
                } finally {
                    Arrays.fill(passphrase, '\0');
                }
            }

            @Override
            protected void done() {
                setBusy(false);
                try {
                    String result = get();
                    outputArea.setText(result);
                    outputArea.setCaretPosition(0);
                    String verb = encrypt ? "Encrypted" : "Decrypted";
                    statusReporter.accept(
                            verb + " successfully with " + alg.getShortName()
                                    + " (" + result.length() + " characters).",
                            false);
                } catch (Exception ex) {
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    String msg = (cause instanceof CryptoException)
                            ? cause.getMessage()
                            : "Operation failed: " + cause.getMessage();
                    statusReporter.accept(msg, true);
                }
            }
        }.execute();
    }

    private void swapOutputToInput() {
        String result = outputArea.getText();
        if (result == null || result.isEmpty()) {
            statusReporter.accept("Nothing in Result yet — encrypt or decrypt some text first.", true);
            return;
        }
        inputArea.setText(result);
        outputArea.setText("");
        statusReporter.accept("Moved Result into Input Text. You can now Decrypt or switch algorithms.", false);
    }

    private void copyOutputToClipboard() {
        String text = outputArea.getText();
        if (text == null || text.isEmpty()) {
            statusReporter.accept("Result is empty — nothing to copy.", true);
            return;
        }
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
        statusReporter.accept("Result copied to clipboard.", false);
    }

    private void pasteFromClipboard() {
        try {
            Object data = Toolkit.getDefaultToolkit().getSystemClipboard().getData(DataFlavor.stringFlavor);
            if (data instanceof String s) {
                inputArea.setText(s);
                statusReporter.accept("Pasted text from clipboard.", false);
            }
        } catch (Exception ex) {
            statusReporter.accept("Clipboard does not contain plain text.", true);
        }
    }

    private void setBusy(boolean busy) {
        encryptBtn.setEnabled(!busy);
        decryptBtn.setEnabled(!busy);
    }
}
