package com.sluice.ui;

import com.sluice.crypto.KeyDerivation;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.util.function.BiConsumer;

/**
 * Shared Secret Key / Passphrase card with Show/Hide toggle, random key generator, and Copy button.
 */
public final class KeyPanel extends JPanel {
    private final JPasswordField keyField = new JPasswordField();
    private final char defaultEchoChar;
    private final JCheckBox showKeyCheck = new JCheckBox("Show key");

    public KeyPanel(BiConsumer<String, Boolean> statusReporter) {
        setLayout(new BorderLayout(0, 8));
        setBackground(Theme.BG_CARD);
        setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER_LIGHT, 1, true),
                BorderFactory.createEmptyBorder(14, 16, 14, 16)
        ));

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
        add(headerRow, BorderLayout.NORTH);

        this.defaultEchoChar = keyField.getEchoChar() == 0 ? '•' : keyField.getEchoChar();
        keyField.setEchoChar(defaultEchoChar);
        keyField.putClientProperty("fontRole", "mono");
        keyField.setBackground(Theme.BG_INPUT);
        keyField.setForeground(Theme.TEXT_PRIMARY);
        keyField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER_LIGHT, 1, true),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)
        ));
        keyField.setToolTipText("Enter any secret password or key. The same key is needed to decrypt.");
        Theme.setAccessible(keyField, "Secret Key", "Enter your secret key or passphrase");

        showKeyCheck.setOpaque(false);
        showKeyCheck.setForeground(Theme.TEXT_PRIMARY);
        showKeyCheck.setToolTipText("Toggle between hidden and visible key text");
        showKeyCheck.addActionListener(e -> updateEchoChar());

        JButton generateBtn = Theme.createOutlineButton("Generate Strong Key");
        generateBtn.setToolTipText("Create a random, easy-to-read secret key");
        generateBtn.addActionListener(e -> {
            String generated = KeyDerivation.generateReadableKey();
            keyField.setText(generated);
            showKeyCheck.setSelected(true);
            updateEchoChar();
            statusReporter.accept("Generated a strong random key. Save or copy it so you can decrypt later.", false);
        });

        JButton copyKeyBtn = Theme.createOutlineButton("Copy Key");
        copyKeyBtn.setToolTipText("Copy the secret key to your clipboard");
        copyKeyBtn.addActionListener(e -> {
            char[] chars = keyField.getPassword();
            if (chars.length == 0) {
                statusReporter.accept("Nothing to copy — enter or generate a secret key first.", true);
                return;
            }
            StringSelection sel = new StringSelection(new String(chars));
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(sel, null);
            statusReporter.accept("Secret key copied to clipboard.", false);
        });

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

        add(inputRow, BorderLayout.CENTER);
    }

    private void updateEchoChar() {
        keyField.setEchoChar(showKeyCheck.isSelected() ? (char) 0 : defaultEchoChar);
    }

    public char[] getPassphrase() {
        return keyField.getPassword();
    }
}
