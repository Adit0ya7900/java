package com.sluice.ui;

import com.sluice.crypto.CryptoAlgorithm;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JToggleButton;
import javax.swing.plaf.basic.BasicToggleButtonUI;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.awt.event.KeyEvent;
import java.util.EnumMap;
import java.util.Map;
import java.util.function.Consumer;

/**
 * One-click algorithm selector card allowing instant switching between AES, IDEA, and DES.
 */
public final class AlgorithmSwitcherPanel extends JPanel {
    private final Map<CryptoAlgorithm, JToggleButton> buttons = new EnumMap<>(CryptoAlgorithm.class);
    private final JLabel algTitleLabel = new JLabel();
    private final JLabel algBadgeLabel = new JLabel();
    private final JLabel algDescLabel = new JLabel();
    private CryptoAlgorithm selectedAlgorithm = CryptoAlgorithm.AES;
    private final Consumer<CryptoAlgorithm> onAlgorithmChanged;

    public AlgorithmSwitcherPanel(Consumer<CryptoAlgorithm> onAlgorithmChanged) {
        this.onAlgorithmChanged = onAlgorithmChanged;
        setLayout(new BorderLayout(0, 10));
        setBackground(Theme.BG_CARD);
        setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER_LIGHT, 1, true),
                BorderFactory.createEmptyBorder(14, 16, 14, 16)
        ));

        JLabel stepLabel = new JLabel("1. Choose Encryption Algorithm (One Click)");
        stepLabel.putClientProperty("fontRole", "heading");
        stepLabel.setForeground(Theme.TEXT_PRIMARY);
        add(stepLabel, BorderLayout.NORTH);

        JPanel switcherRow = new JPanel(new GridLayout(1, 3, 10, 0));
        switcherRow.setOpaque(false);

        ButtonGroup group = new ButtonGroup();
        int mnemonicIndex = 0;
        int[] mnemonics = {KeyEvent.VK_1, KeyEvent.VK_2, KeyEvent.VK_3};
        for (CryptoAlgorithm alg : CryptoAlgorithm.values()) {
            JToggleButton btn = createAlgorithmButton(alg, mnemonics[mnemonicIndex++]);
            group.add(btn);
            buttons.put(alg, btn);
            switcherRow.add(btn);
        }

        JPanel infoBanner = buildInfoBanner();

        JPanel center = new JPanel();
        center.setLayout(new BoxLayout(center, BoxLayout.Y_AXIS));
        center.setOpaque(false);
        center.add(switcherRow);
        center.add(Box.createVerticalStrut(10));
        center.add(infoBanner);

        add(center, BorderLayout.CENTER);
        selectAlgorithm(CryptoAlgorithm.AES, false);
    }

    private JToggleButton createAlgorithmButton(CryptoAlgorithm alg, int mnemonic) {
        String label = "<html><center><b>" + alg.getShortName() + "</b><br>"
                + "<span style='font-size:0.85em'>" + alg.getBadge() + "</span></center></html>";
        JToggleButton btn = new JToggleButton(label) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                boolean selected = isSelected();
                Color fill = selected
                        ? Theme.ACCENT_PRIMARY
                        : (getModel().isRollover() ? Theme.BG_SUBTLE : Theme.BG_INPUT);
                g2.setColor(fill);
                g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 10, 10);
                g2.setColor(selected ? Theme.ACCENT_PRIMARY_HOVER : Theme.BORDER_LIGHT);
                g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 10, 10);
                g2.dispose();
                setForeground(selected ? Color.WHITE : Theme.TEXT_PRIMARY);
                super.paintComponent(g);
            }
        };
        btn.setUI(new BasicToggleButtonUI());
        btn.setOpaque(false);
        btn.setContentAreaFilled(false);
        btn.setBorderPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        btn.setMnemonic(mnemonic);
        btn.setToolTipText(alg.getFullName() + " — " + alg.getDescription());
        Theme.setAccessible(btn, alg.getShortName(), alg.getFullName() + ". " + alg.getDescription());
        btn.addActionListener(e -> selectAlgorithm(alg, true));
        return btn;
    }

    private JPanel buildInfoBanner() {
        JPanel banner = new JPanel(new BorderLayout(8, 4));
        banner.setBackground(Theme.BG_SUBTLE);
        banner.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(0xC7, 0xD2, 0xFE), 1, true),
                BorderFactory.createEmptyBorder(9, 12, 9, 12)
        ));

        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.setOpaque(false);
        algTitleLabel.putClientProperty("fontRole", "bold");
        algTitleLabel.setForeground(Theme.TEXT_PRIMARY);
        algBadgeLabel.putClientProperty("fontRole", "subtext");
        algBadgeLabel.setForeground(Theme.ACCENT_PRIMARY_HOVER);
        top.add(algTitleLabel, BorderLayout.WEST);
        top.add(algBadgeLabel, BorderLayout.EAST);

        algDescLabel.putClientProperty("fontRole", "subtext");
        algDescLabel.setForeground(Theme.TEXT_SECONDARY);

        banner.add(top, BorderLayout.NORTH);
        banner.add(algDescLabel, BorderLayout.SOUTH);
        return banner;
    }

    public void selectAlgorithm(CryptoAlgorithm alg, boolean notify) {
        this.selectedAlgorithm = alg;
        JToggleButton target = buttons.get(alg);
        if (target != null) {
            target.setSelected(true);
        }
        algTitleLabel.setText(alg.getFullName());
        algBadgeLabel.setText(alg.getKeyBits() + "-bit key · " + (alg.getBlockBytes() * 8) + "-bit block");
        algDescLabel.setText(alg.getDescription());
        repaint();
        if (notify && onAlgorithmChanged != null) {
            onAlgorithmChanged.accept(alg);
        }
    }

    public CryptoAlgorithm getSelectedAlgorithm() {
        return selectedAlgorithm;
    }
}
