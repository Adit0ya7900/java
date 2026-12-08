package com.sluice.ui;

import com.sluice.crypto.CryptoAlgorithm;
import com.sluice.crypto.CryptoException;
import com.sluice.crypto.KeyDerivation;
import com.sluice.crypto.RsaKeys;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.security.KeyPair;
import java.util.function.BiConsumer;

/**
 * Adaptive key card: shared passphrase for AES/IDEA, or Public/Private key pair for RSA.
 */
public final class KeyPanel extends JPanel {
    private static final String CARD_SYMMETRIC = "SYMMETRIC";
    private static final String CARD_RSA = "RSA";

    private final BiConsumer<String, Boolean> statusReporter;
    private final CardLayout cardLayout = new CardLayout();
    private final JPanel cards = new JPanel(cardLayout);

    private final JPasswordField keyField = new JPasswordField();
    private final char defaultEchoChar;
    private final JCheckBox showKeyCheck = new JCheckBox("Show key");

    private final JTextField publicKeyField = new JTextField();
    private final JPasswordField privateKeyField = new JPasswordField();
    private final JCheckBox showPrivateCheck = new JCheckBox("Show");
    private JButton generateRsaBtn;

    private CryptoAlgorithm currentAlgorithm = CryptoAlgorithm.AES;

    public KeyPanel(BiConsumer<String, Boolean> statusReporter) {
        this.statusReporter = statusReporter;
        this.defaultEchoChar = keyField.getEchoChar() == 0 ? '•' : keyField.getEchoChar();

        setLayout(new BorderLayout());
        setBackground(Theme.BG_CARD);
        setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER_LIGHT, 1, true),
                BorderFactory.createEmptyBorder(14, 16, 14, 16)
        ));

        cards.setOpaque(false);
        cards.add(buildSymmetricCard(), CARD_SYMMETRIC);
        cards.add(buildRsaCard(), CARD_RSA);
        add(cards, BorderLayout.CENTER);
        setAlgorithm(CryptoAlgorithm.AES);
    }

    private JPanel buildSymmetricCard() {
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.setOpaque(false);

        JPanel headerRow = new JPanel(new BorderLayout(8, 0));
        headerRow.setOpaque(false);

        JLabel title = new JLabel("2. Enter Secret Key / Passphrase");
        title.putClientProperty("fontRole", "heading");
        title.setForeground(Theme.TEXT_PRIMARY);

        JLabel hint = new JLabel("Any word or phrase works — remember it to decrypt later");
        hint.putClientProperty("fontRole", "subtext");
        hint.setForeground(Theme.TEXT_SECONDARY);

        headerRow.add(title, BorderLayout.WEST);
        headerRow.add(hint, BorderLayout.EAST);
        panel.add(headerRow, BorderLayout.NORTH);

        styleKeyField(keyField, "Enter any secret password or key. The same key is needed to decrypt.",
                "Secret Key", "Enter your secret key or passphrase");
        keyField.setEchoChar(defaultEchoChar);

        showKeyCheck.setOpaque(false);
        showKeyCheck.setForeground(Theme.TEXT_PRIMARY);
        showKeyCheck.setToolTipText("Toggle between hidden and visible key text");
        showKeyCheck.addActionListener(e -> updateEchoChar(keyField, showKeyCheck.isSelected()));

        JButton generateBtn = Theme.createOutlineButton("Generate Strong Key");
        generateBtn.setToolTipText("Create a random, easy-to-read secret key");
        generateBtn.addActionListener(e -> {
            String generated = KeyDerivation.generateReadableKey();
            keyField.setText(generated);
            showKeyCheck.setSelected(true);
            updateEchoChar(keyField, true);
            statusReporter.accept("Generated a strong random key. Save or copy it so you can decrypt later.", false);
        });

        JButton copyKeyBtn = Theme.createOutlineButton("Copy Key");
        copyKeyBtn.setToolTipText("Copy the secret key to your clipboard");
        copyKeyBtn.addActionListener(e -> copyCharsToClipboard(
                keyField.getPassword(),
                "Nothing to copy — enter or generate a secret key first.",
                "Secret key copied to clipboard."));

        JPanel controlsRow = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        controlsRow.setOpaque(false);
        controlsRow.add(showKeyCheck);
        controlsRow.add(generateBtn);
        controlsRow.add(copyKeyBtn);

        JPanel inputRow = new JPanel();
        inputRow.setLayout(new BoxLayout(inputRow, BoxLayout.X_AXIS));
        inputRow.setOpaque(false);
        inputRow.add(keyField);
        inputRow.add(Box.createHorizontalStrut(8));
        inputRow.add(controlsRow);

        panel.add(inputRow, BorderLayout.CENTER);
        return panel;
    }

    private JPanel buildRsaCard() {
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.setOpaque(false);

        JPanel headerRow = new JPanel(new BorderLayout(8, 0));
        headerRow.setOpaque(false);

        JPanel titleGroup = new JPanel();
        titleGroup.setLayout(new BoxLayout(titleGroup, BoxLayout.Y_AXIS));
        titleGroup.setOpaque(false);

        JLabel title = new JLabel("2. RSA Key Pair");
        title.putClientProperty("fontRole", "heading");
        title.setForeground(Theme.TEXT_PRIMARY);

        JLabel hint = new JLabel("Public Key encrypts · matching Private Key decrypts (Base64 or PEM)");
        hint.putClientProperty("fontRole", "subtext");
        hint.setForeground(Theme.TEXT_SECONDARY);

        titleGroup.add(title);
        titleGroup.add(hint);

        generateRsaBtn = Theme.createOutlineButton("Generate RSA Key Pair");
        generateRsaBtn.setToolTipText("Create a fresh 2048-bit RSA Public & Private key pair");
        generateRsaBtn.addActionListener(e -> generateRsaKeyPair());

        headerRow.add(titleGroup, BorderLayout.WEST);
        headerRow.add(generateRsaBtn, BorderLayout.EAST);
        panel.add(headerRow, BorderLayout.NORTH);

        styleKeyField(publicKeyField,
                "Paste the recipient's RSA Public Key (Base64 or PEM) to encrypt, or click Generate RSA Key Pair.",
                "RSA Public Key", "Enter RSA Public Key for encryption");
        styleKeyField(privateKeyField,
                "Paste your RSA Private Key (Base64 or PEM) to decrypt.",
                "RSA Private Key", "Enter RSA Private Key for decryption");
        privateKeyField.setEchoChar(defaultEchoChar);

        showPrivateCheck.setOpaque(false);
        showPrivateCheck.setForeground(Theme.TEXT_PRIMARY);
        showPrivateCheck.setToolTipText("Show or mask the RSA Private Key");
        showPrivateCheck.addActionListener(e -> updateEchoChar(privateKeyField, showPrivateCheck.isSelected()));

        JPanel pubRow = buildRsaKeyRow("Public Key (Encrypt):", publicKeyField, null,
                () -> pasteIntoField(publicKeyField, "Pasted RSA Public Key from clipboard."),
                () -> copyStringToClipboard(publicKeyField.getText(),
                        "Public Key is empty — enter or generate a key pair first.",
                        "RSA Public Key copied to clipboard."));

        JPanel privRow = buildRsaKeyRow("Private Key (Decrypt):", privateKeyField, showPrivateCheck,
                () -> pasteIntoField(privateKeyField, "Pasted RSA Private Key from clipboard."),
                () -> copyCharsToClipboard(privateKeyField.getPassword(),
                        "Private Key is empty — enter or generate a key pair first.",
                        "RSA Private Key copied to clipboard."));

        JPanel rows = new JPanel();
        rows.setLayout(new BoxLayout(rows, BoxLayout.Y_AXIS));
        rows.setOpaque(false);
        rows.add(pubRow);
        rows.add(Box.createVerticalStrut(6));
        rows.add(privRow);

        panel.add(rows, BorderLayout.CENTER);
        return panel;
    }

    private JPanel buildRsaKeyRow(
            String labelText,
            JTextField field,
            JCheckBox optionalShowToggle,
            Runnable onPaste,
            Runnable onCopy
    ) {
        JPanel row = new JPanel(new BorderLayout(8, 0));
        row.setOpaque(false);

        JLabel label = new JLabel(labelText);
        label.putClientProperty("fontRole", "bold");
        label.setForeground(Theme.TEXT_PRIMARY);
        label.setPreferredSize(new Dimension(170, 30));

        JButton pasteBtn = Theme.createOutlineButton("Paste");
        pasteBtn.setToolTipText("Paste key from clipboard");
        pasteBtn.addActionListener(e -> onPaste.run());

        JButton copyBtn = Theme.createOutlineButton("Copy");
        copyBtn.setToolTipText("Copy key to clipboard");
        copyBtn.addActionListener(e -> onCopy.run());

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        actions.setOpaque(false);
        if (optionalShowToggle != null) {
            actions.add(optionalShowToggle);
        }
        actions.add(pasteBtn);
        actions.add(copyBtn);

        row.add(label, BorderLayout.WEST);
        row.add(field, BorderLayout.CENTER);
        row.add(actions, BorderLayout.EAST);
        return row;
    }

    private static void styleKeyField(JTextField field, String tooltip, String accName, String accDesc) {
        field.putClientProperty("fontRole", "mono");
        field.setBackground(Theme.BG_INPUT);
        field.setForeground(Theme.TEXT_PRIMARY);
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER_LIGHT, 1, true),
                BorderFactory.createEmptyBorder(7, 10, 7, 10)
        ));
        field.setToolTipText(tooltip);
        Theme.setAccessible(field, accName, accDesc);
    }

    private void generateRsaKeyPair() {
        generateRsaBtn.setEnabled(false);
        statusReporter.accept("Generating 2048-bit RSA key pair...", false);
        new SwingWorker<KeyPair, Void>() {
            @Override
            protected KeyPair doInBackground() throws CryptoException {
                return RsaKeys.generateKeyPair();
            }

            @Override
            protected void done() {
                generateRsaBtn.setEnabled(true);
                try {
                    KeyPair pair = get();
                    publicKeyField.setText(RsaKeys.encodePublicKey(pair.getPublic()));
                    publicKeyField.setCaretPosition(0);
                    privateKeyField.setText(RsaKeys.encodePrivateKey(pair.getPrivate()));
                    privateKeyField.setCaretPosition(0);
                    statusReporter.accept(
                            "Generated 2048-bit RSA key pair. Share Public Key to encrypt; keep Private Key secret.",
                            false);
                } catch (Exception ex) {
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    statusReporter.accept("Failed to generate RSA key pair: " + cause.getMessage(), true);
                }
            }
        }.execute();
    }

    private void updateEchoChar(JPasswordField field, boolean show) {
        field.setEchoChar(show ? (char) 0 : defaultEchoChar);
    }

    private void copyCharsToClipboard(char[] chars, String emptyMsg, String okMsg) {
        if (chars == null || chars.length == 0) {
            statusReporter.accept(emptyMsg, true);
            return;
        }
        copyStringToClipboard(new String(chars), emptyMsg, okMsg);
    }

    private void copyStringToClipboard(String text, String emptyMsg, String okMsg) {
        if (text == null || text.isBlank()) {
            statusReporter.accept(emptyMsg, true);
            return;
        }
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text.trim()), null);
        statusReporter.accept(okMsg, false);
    }

    private void pasteIntoField(JTextField field, String okMsg) {
        try {
            Object data = Toolkit.getDefaultToolkit().getSystemClipboard().getData(DataFlavor.stringFlavor);
            if (data instanceof String s) {
                field.setText(s.trim());
                field.setCaretPosition(0);
                statusReporter.accept(okMsg, false);
            }
        } catch (Exception ex) {
            statusReporter.accept("Clipboard does not contain plain text.", true);
        }
    }

    public void setAlgorithm(CryptoAlgorithm algorithm) {
        this.currentAlgorithm = algorithm == null ? CryptoAlgorithm.AES : algorithm;
        cardLayout.show(cards, this.currentAlgorithm.isAsymmetric() ? CARD_RSA : CARD_SYMMETRIC);
        revalidate();
        repaint();
    }

    public char[] getKeyMaterial(boolean forEncryption) {
        if (currentAlgorithm.isAsymmetric()) {
            return forEncryption
                    ? publicKeyField.getText().toCharArray()
                    : privateKeyField.getPassword();
        }
        return keyField.getPassword();
    }

    public char[] getPassphrase() {
        return keyField.getPassword();
    }
}
