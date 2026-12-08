package com.sluice.ui;

import com.sluice.crypto.CryptoAlgorithm;
import com.sluice.crypto.CryptoException;
import com.sluice.crypto.CryptoService;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Simple file encryption and decryption workspace with smart output filename suggestions.
 */
public final class FileCryptoPanel extends JPanel {
    private final CryptoService cryptoService;
    private final Supplier<CryptoAlgorithm> algorithmSupplier;
    private final Function<Boolean, char[]> keySupplier;
    private final BiConsumer<String, Boolean> statusReporter;

    private final JTextField inputPathField = new JTextField();
    private final JTextField outputPathField = new JTextField();
    private final JButton encryptFileBtn;
    private final JButton decryptFileBtn;

    public FileCryptoPanel(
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

        JPanel card = Theme.createCardPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));

        JLabel title = new JLabel("3. Choose Files to Encrypt or Decrypt");
        title.putClientProperty("fontRole", "heading");
        title.setForeground(Theme.TEXT_PRIMARY);
        title.setAlignmentX(LEFT_ALIGNMENT);
        card.add(title);
        card.add(Box.createVerticalStrut(6));

        JLabel tip = new JLabel("Your original file is never overwritten — Sluice writes a new encrypted or decrypted copy.");
        tip.putClientProperty("fontRole", "subtext");
        tip.setForeground(Theme.TEXT_SECONDARY);
        tip.setAlignmentX(LEFT_ALIGNMENT);
        card.add(tip);
        card.add(Box.createVerticalStrut(14));

        configurePathField(inputPathField, "Input file path");
        configurePathField(outputPathField, "Output file path");

        card.add(buildFileRow("Input File:", inputPathField, "Browse...", e -> chooseInputFile()));
        card.add(Box.createVerticalStrut(12));
        card.add(buildFileRow("Output File:", outputPathField, "Save As...", e -> chooseOutputFile()));
        card.add(Box.createVerticalStrut(16));

        encryptFileBtn = Theme.createActionButton(
                "Encrypt File", Theme.ACCENT_PRIMARY, Theme.ACCENT_PRIMARY_HOVER, Color.WHITE);
        encryptFileBtn.putClientProperty("fontRole", "bold");
        encryptFileBtn.addActionListener(e -> runFileCrypto(true));

        decryptFileBtn = Theme.createActionButton(
                "Decrypt File", Theme.ACCENT_TEAL, Theme.ACCENT_TEAL_HOVER, Color.WHITE);
        decryptFileBtn.putClientProperty("fontRole", "bold");
        decryptFileBtn.addActionListener(e -> runFileCrypto(false));

        JPanel actionRow = new JPanel(new FlowLayout(FlowLayout.CENTER, 14, 0));
        actionRow.setOpaque(false);
        actionRow.setAlignmentX(LEFT_ALIGNMENT);
        actionRow.add(encryptFileBtn);
        actionRow.add(decryptFileBtn);
        card.add(actionRow);

        add(card);
        add(Box.createVerticalGlue());
    }

    private void configurePathField(JTextField field, String accessibleName) {
        field.putClientProperty("fontRole", "mono");
        field.setBackground(Theme.BG_INPUT);
        field.setForeground(Theme.TEXT_PRIMARY);
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER_LIGHT, 1, true),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)
        ));
        Theme.setAccessible(field, accessibleName, accessibleName);
    }

    private JPanel buildFileRow(
            String labelText,
            JTextField field,
            String buttonText,
            java.awt.event.ActionListener listener
    ) {
        JPanel row = new JPanel(new BorderLayout(8, 6));
        row.setOpaque(false);
        row.setAlignmentX(LEFT_ALIGNMENT);

        JLabel label = new JLabel(labelText);
        label.putClientProperty("fontRole", "bold");
        label.setForeground(Theme.TEXT_PRIMARY);

        JButton btn = Theme.createOutlineButton(buttonText);
        btn.addActionListener(listener);

        row.add(label, BorderLayout.NORTH);
        row.add(field, BorderLayout.CENTER);
        row.add(btn, BorderLayout.EAST);
        return row;
    }

    private void chooseInputFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Select Input File");
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            File file = chooser.getSelectedFile();
            inputPathField.setText(file.getAbsolutePath());
            outputPathField.setText(suggestOutputPath(file.getAbsolutePath()));
            statusReporter.accept("Selected file: " + file.getName(), false);
        }
    }

    private void chooseOutputFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Choose Output File Location");
        String current = outputPathField.getText().trim();
        if (!current.isEmpty()) {
            chooser.setSelectedFile(new File(current));
        }
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            outputPathField.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    private static String suggestOutputPath(String inputPath) {
        if (inputPath.endsWith(".enc")) {
            String stripped = inputPath.substring(0, inputPath.length() - 4);
            int dot = stripped.lastIndexOf('.');
            if (dot > stripped.lastIndexOf(File.separatorChar)) {
                return stripped.substring(0, dot) + ".decrypted" + stripped.substring(dot);
            }
            return stripped + ".decrypted";
        }
        return inputPath + ".enc";
    }

    private void runFileCrypto(boolean encrypt) {
        String inText = inputPathField.getText().trim();
        String outText = outputPathField.getText().trim();
        if (inText.isEmpty()) {
            statusReporter.accept("Please choose an input file first.", true);
            return;
        }
        if (outText.isEmpty()) {
            outText = suggestOutputPath(inText);
            outputPathField.setText(outText);
        }

        Path inputPath = Path.of(inText);
        Path outputPath = Path.of(outText);

        if (Files.exists(outputPath)) {
            int choice = JOptionPane.showConfirmDialog(
                    this,
                    "The output file already exists:\n" + outputPath.getFileName() + "\n\nReplace it?",
                    "Confirm Overwrite",
                    JOptionPane.YES_NO_OPTION,
                    JOptionPane.WARNING_MESSAGE
            );
            if (choice != JOptionPane.YES_OPTION) {
                return;
            }
        }

        CryptoAlgorithm alg = algorithmSupplier.get();
        char[] passphrase = keySupplier.apply(encrypt);
        setBusy(true);
        statusReporter.accept(
                (encrypt ? "Encrypting" : "Decrypting") + " file with " + alg.getShortName() + "...",
                false);

        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws Exception {
                try {
                    if (encrypt) {
                        cryptoService.encryptFile(alg, inputPath, outputPath, passphrase);
                    } else {
                        cryptoService.decryptFile(alg, inputPath, outputPath, passphrase);
                    }
                    return null;
                } finally {
                    Arrays.fill(passphrase, '\0');
                }
            }

            @Override
            protected void done() {
                setBusy(false);
                try {
                    get();
                    String verb = encrypt ? "Encrypted" : "Decrypted";
                    statusReporter.accept(
                            verb + " file saved to: " + outputPath.getFileName()
                                    + " (using " + alg.getShortName() + ").",
                            false);
                } catch (Exception ex) {
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    String msg = (cause instanceof CryptoException)
                            ? cause.getMessage()
                            : "File operation failed: " + cause.getMessage();
                    statusReporter.accept(msg, true);
                }
            }
        }.execute();
    }

    private void setBusy(boolean busy) {
        encryptFileBtn.setEnabled(!busy);
        decryptFileBtn.setEnabled(!busy);
    }
}
