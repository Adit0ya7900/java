package com.sluice.ui;

import com.sluice.crypto.CryptoAlgorithm;
import com.sluice.crypto.CryptoService;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.WindowConstants;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;

/**
 * Main application window providing a simple, accessible interface for AES, IDEA, and RSA.
 */
public final class SluiceFrame extends JFrame {
    private final CryptoService cryptoService = new CryptoService();
    private final JLabel statusLabel = new JLabel("Ready. Choose an algorithm, enter a secret key, and click Encrypt or Decrypt.");
    private final JPanel statusBar = new JPanel(new BorderLayout());
    private KeyPanel keyPanel;
    private boolean largeText = false;

    public SluiceFrame() {
        super("Sluice — AES, IDEA & RSA Encryption");
        setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
        setMinimumSize(new Dimension(760, 760));
        setPreferredSize(new Dimension(820, 800));

        JPanel root = new JPanel(new BorderLayout(0, 12));
        root.setBackground(Theme.BG_WINDOW);
        root.setBorder(BorderFactory.createEmptyBorder(16, 18, 14, 18));

        AlgorithmSwitcherPanel algorithmSwitcher = new AlgorithmSwitcherPanel(this::onAlgorithmSwitched);
        keyPanel = new KeyPanel(this::setStatus);

        TextCryptoPanel textPanel = new TextCryptoPanel(
                cryptoService,
                algorithmSwitcher::getSelectedAlgorithm,
                keyPanel::getKeyMaterial,
                this::setStatus
        );
        FileCryptoPanel filePanel = new FileCryptoPanel(
                cryptoService,
                algorithmSwitcher::getSelectedAlgorithm,
                keyPanel::getKeyMaterial,
                this::setStatus
        );

        JTabbedPane modeTabs = new JTabbedPane();
        modeTabs.setOpaque(false);
        modeTabs.addTab("Text Encryption", textPanel);
        modeTabs.addTab("File Encryption", filePanel);
        modeTabs.setToolTipTextAt(0, "Encrypt or decrypt messages and pasted text");
        modeTabs.setToolTipTextAt(1, "Encrypt or decrypt files on your computer");

        JPanel mainStack = new JPanel();
        mainStack.setLayout(new BoxLayout(mainStack, BoxLayout.Y_AXIS));
        mainStack.setOpaque(false);
        mainStack.add(algorithmSwitcher);
        mainStack.add(Box.createVerticalStrut(10));
        mainStack.add(keyPanel);
        mainStack.add(Box.createVerticalStrut(10));
        mainStack.add(modeTabs);

        root.add(buildHeader(), BorderLayout.NORTH);
        root.add(mainStack, BorderLayout.CENTER);
        root.add(buildStatusBar(), BorderLayout.SOUTH);

        setContentPane(root);
        Theme.scaleFonts(getContentPane(), largeText);
        setStatus("Ready. Using AES — switch algorithms anytime with one click.", false);
        pack();
        setLocationRelativeTo(null);
    }

    private JPanel buildHeader() {
        JPanel header = new JPanel(new BorderLayout(12, 0));
        header.setOpaque(false);

        JPanel titleGroup = new JPanel();
        titleGroup.setLayout(new BoxLayout(titleGroup, BoxLayout.Y_AXIS));
        titleGroup.setOpaque(false);

        JLabel title = new JLabel("Sluice Encryption Tool");
        title.putClientProperty("fontRole", "title");
        title.setForeground(Theme.TEXT_PRIMARY);

        JLabel subtitle = new JLabel("Easy, one-click encryption & decryption with AES, IDEA, and RSA");
        subtitle.putClientProperty("fontRole", "subtext");
        subtitle.setForeground(Theme.TEXT_SECONDARY);

        titleGroup.add(title);
        titleGroup.add(subtitle);

        JPanel rightControls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        rightControls.setOpaque(false);

        JCheckBox largeTextToggle = new JCheckBox("Large Text");
        largeTextToggle.setOpaque(false);
        largeTextToggle.setForeground(Theme.TEXT_PRIMARY);
        largeTextToggle.setToolTipText("Increase text size across the whole window for easier reading");
        largeTextToggle.addActionListener(e -> {
            largeText = largeTextToggle.isSelected();
            Theme.scaleFonts(getContentPane(), largeText);
            revalidate();
            repaint();
            setStatus(largeText ? "Switched to Large Text mode." : "Switched to Standard Text size.", false);
        });

        JButton guideBtn = Theme.createOutlineButton("Compare Algorithms");
        guideBtn.setToolTipText("See a simple comparison of AES, IDEA, and RSA");
        guideBtn.addActionListener(e -> new AlgorithmGuideDialog(this, largeText).setVisible(true));

        rightControls.add(largeTextToggle);
        rightControls.add(guideBtn);

        header.add(titleGroup, BorderLayout.WEST);
        header.add(rightControls, BorderLayout.EAST);
        return header;
    }

    private JPanel buildStatusBar() {
        statusBar.setBackground(Theme.STATUS_NEUTRAL_BG);
        statusBar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER_LIGHT, 1, true),
                BorderFactory.createEmptyBorder(9, 12, 9, 12)
        ));
        statusLabel.setForeground(Theme.TEXT_PRIMARY);
        Theme.setAccessible(statusLabel, "Status Message", "Shows confirmation or error messages");
        statusBar.add(statusLabel, BorderLayout.CENTER);
        return statusBar;
    }

    private void onAlgorithmSwitched(CryptoAlgorithm alg) {
        if (keyPanel != null) {
            keyPanel.setAlgorithm(alg);
        }
        String extra = alg.isAsymmetric() ? " Enter or generate an RSA key pair." : "";
        setStatus("Switched to " + alg.getShortName() + " (" + alg.getBadge() + ")." + extra, false);
    }

    private void setStatus(String message, boolean error) {
        statusLabel.setText(message);
        if (error) {
            statusBar.setBackground(Theme.STATUS_ERROR_BG);
            statusLabel.setForeground(Theme.STATUS_ERROR_FG);
        } else if (message.startsWith("Encrypted") || message.startsWith("Decrypted") || message.contains("copied")) {
            statusBar.setBackground(Theme.STATUS_SUCCESS_BG);
            statusLabel.setForeground(Theme.STATUS_SUCCESS_FG);
        } else {
            statusBar.setBackground(Theme.STATUS_NEUTRAL_BG);
            statusLabel.setForeground(Theme.TEXT_PRIMARY);
        }
    }
}
