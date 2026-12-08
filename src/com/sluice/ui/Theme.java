package com.sluice.ui;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.border.Border;
import javax.swing.plaf.basic.BasicButtonUI;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Cursor;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.RenderingHints;

/**
 * Shared accessible color palette, typography, and Swing component styling helpers.
 */
public final class Theme {
    public static final Color BG_WINDOW = new Color(0xF5, 0xF7, 0xFB);
    public static final Color BG_CARD = Color.WHITE;
    public static final Color BG_SUBTLE = new Color(0xEE, 0xF2, 0xFF);
    public static final Color BG_INPUT = new Color(0xFB, 0xFC, 0xFE);

    public static final Color BORDER_LIGHT = new Color(0xD8, 0xE0, 0xEC);
    public static final Color BORDER_STRONG = new Color(0x94, 0xA3, 0xB8);

    public static final Color TEXT_PRIMARY = new Color(0x0F, 0x17, 0x2A);
    public static final Color TEXT_SECONDARY = new Color(0x47, 0x55, 0x69);

    public static final Color ACCENT_PRIMARY = new Color(0x25, 0x63, 0xEB);
    public static final Color ACCENT_PRIMARY_HOVER = new Color(0x1D, 0x4E, 0xD8);
    public static final Color ACCENT_TEAL = new Color(0x0F, 0x76, 0x6E);
    public static final Color ACCENT_TEAL_HOVER = new Color(0x11, 0x5E, 0x59);

    public static final Color STATUS_NEUTRAL_BG = new Color(0xF1, 0xF5, 0xF9);
    public static final Color STATUS_SUCCESS_BG = new Color(0xEC, 0xFD, 0xF5);
    public static final Color STATUS_SUCCESS_FG = new Color(0x06, 0x5F, 0x46);
    public static final Color STATUS_ERROR_BG = new Color(0xFE, 0xF2, 0xF2);
    public static final Color STATUS_ERROR_FG = new Color(0x99, 0x1B, 0x1B);

    private static final String UI_FONT_FAMILY = "SansSerif";
    private static final String MONO_FONT_FAMILY = "Monospaced";

    private Theme() {
    }

    public static Font uiFont(boolean large, int style, int delta) {
        int base = large ? 16 : 13;
        return new Font(UI_FONT_FAMILY, style, Math.max(11, base + delta));
    }

    public static Font monoFont(boolean large) {
        int base = large ? 16 : 13;
        return new Font(MONO_FONT_FAMILY, Font.PLAIN, base);
    }

    public static JPanel createCardPanel() {
        JPanel panel = new JPanel();
        panel.setBackground(BG_CARD);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_LIGHT, 1, true),
                BorderFactory.createEmptyBorder(14, 16, 14, 16)
        ));
        return panel;
    }

    public static JButton createActionButton(String text, Color bg, Color hoverBg, Color fg) {
        JButton button = new JButton(text) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Color fill = !isEnabled()
                        ? BORDER_LIGHT
                        : (getModel().isPressed() || getModel().isRollover() ? hoverBg : bg);
                g2.setColor(fill);
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 10, 10);
                g2.dispose();
                super.paintComponent(g);
            }
        };
        button.setUI(new BasicButtonUI());
        button.setOpaque(false);
        button.setContentAreaFilled(false);
        button.setBorderPainted(false);
        button.setFocusPainted(true);
        button.setForeground(fg);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setBorder(BorderFactory.createEmptyBorder(10, 20, 10, 20));
        return button;
    }

    public static JButton createOutlineButton(String text) {
        JButton button = new JButton(text) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Color fill = getModel().isRollover() ? new Color(0xF1, 0xF5, 0xF9) : Color.WHITE;
                g2.setColor(fill);
                g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 8, 8);
                g2.setColor(BORDER_STRONG);
                g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 8, 8);
                g2.dispose();
                super.paintComponent(g);
            }
        };
        button.setUI(new BasicButtonUI());
        button.setOpaque(false);
        button.setContentAreaFilled(false);
        button.setBorderPainted(false);
        button.setForeground(TEXT_PRIMARY);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setBorder(BorderFactory.createEmptyBorder(7, 13, 7, 13));
        return button;
    }

    public static JScrollPane wrapTextArea(JTextArea area) {
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setBackground(BG_INPUT);
        area.setForeground(TEXT_PRIMARY);
        area.setMargin(new Insets(8, 10, 8, 10));
        JScrollPane scroll = new JScrollPane(area);
        Border line = BorderFactory.createLineBorder(BORDER_LIGHT, 1, true);
        scroll.setBorder(line);
        return scroll;
    }

    public static void setAccessible(JComponent component, String name, String description) {
        component.getAccessibleContext().setAccessibleName(name);
        component.getAccessibleContext().setAccessibleDescription(description);
    }

    /**
     * Scales fonts recursively when toggling Large Text mode, keeping monospaced areas monospaced.
     */
    public static void scaleFonts(Component root, boolean large) {
        if (root instanceof JComponent jc) {
            Object role = jc.getClientProperty("fontRole");
            if ("title".equals(role)) {
                jc.setFont(uiFont(large, Font.BOLD, 8));
            } else if ("heading".equals(role)) {
                jc.setFont(uiFont(large, Font.BOLD, 2));
            } else if ("subtext".equals(role)) {
                jc.setFont(uiFont(large, Font.PLAIN, -1));
            } else if ("mono".equals(role)) {
                jc.setFont(monoFont(large));
            } else if ("bold".equals(role)) {
                jc.setFont(uiFont(large, Font.BOLD, 0));
            } else {
                jc.setFont(uiFont(large, Font.PLAIN, 0));
            }
        }
        if (root instanceof Container container) {
            for (Component child : container.getComponents()) {
                scaleFonts(child, large);
            }
        }
    }
}
