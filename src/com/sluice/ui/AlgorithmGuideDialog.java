package com.sluice.ui;

import com.sluice.crypto.CryptoAlgorithm;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;

/**
 * Plain-English guide comparing AES, IDEA, and DES for beginners.
 */
public final class AlgorithmGuideDialog extends JDialog {
    public AlgorithmGuideDialog(JFrame owner, boolean largeText) {
        super(owner, "About AES, IDEA & DES", true);
        setLayout(new BorderLayout(0, 12));
        getContentPane().setBackground(Theme.BG_WINDOW);

        JPanel content = new JPanel();
        content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));
        content.setOpaque(false);
        content.setBorder(BorderFactory.createEmptyBorder(16, 18, 8, 18));

        JLabel intro = new JLabel(
                "<html><b>Which algorithm should I pick?</b><br>"
                        + "All three work the exact same way here — just make sure you use the "
                        + "<b>same algorithm</b> and <b>same secret key</b> when decrypting.</html>");
        intro.setForeground(Theme.TEXT_PRIMARY);
        intro.setAlignmentX(LEFT_ALIGNMENT);
        content.add(intro);
        content.add(Box.createVerticalStrut(12));

        for (CryptoAlgorithm alg : CryptoAlgorithm.values()) {
            JPanel card = Theme.createCardPanel();
            card.setLayout(new BorderLayout(0, 4));
            card.setAlignmentX(LEFT_ALIGNMENT);

            JLabel title = new JLabel(alg.getFullName() + " (" + alg.getBadge() + ")");
            title.putClientProperty("fontRole", "bold");
            title.setForeground(Theme.ACCENT_PRIMARY_HOVER);

            JLabel details = new JLabel(
                    "<html>" + alg.getDescription() + "<br>"
                            + "<span style='color:#475569'>Key size: " + alg.getKeyBits()
                            + " bits · Block size: " + (alg.getBlockBytes() * 8)
                            + " bits · Mode: CBC with PKCS#5 padding</span></html>");
            details.setForeground(Theme.TEXT_PRIMARY);

            card.add(title, BorderLayout.NORTH);
            card.add(details, BorderLayout.CENTER);
            content.add(card);
            content.add(Box.createVerticalStrut(8));
        }

        JButton closeBtn = Theme.createActionButton(
                "Got It", Theme.ACCENT_PRIMARY, Theme.ACCENT_PRIMARY_HOVER, Color.WHITE);
        closeBtn.putClientProperty("fontRole", "bold");
        closeBtn.addActionListener(e -> dispose());

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 18, 10));
        footer.setOpaque(false);
        footer.add(closeBtn);

        add(content, BorderLayout.CENTER);
        add(footer, BorderLayout.SOUTH);

        Theme.scaleFonts(this, largeText);
        pack();
        setMinimumSize(new java.awt.Dimension(540, 400));
        setLocationRelativeTo(owner);
    }
}
