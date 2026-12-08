package com.sluice.ui;

import com.sluice.crypto.CryptoAlgorithm;
import com.sluice.crypto.CryptoService;

import javax.swing.SwingUtilities;

/**
 * Verifies GUI panels instantiate cleanly and one-click algorithm switching updates state.
 */
public final class GuiSmokeTest {
    public static void main(String[] args) throws Exception {
        System.setProperty("java.awt.headless", "true");
        SwingUtilities.invokeAndWait(() -> {
            CryptoAlgorithm[] observed = new CryptoAlgorithm[1];
            AlgorithmSwitcherPanel switcher = new AlgorithmSwitcherPanel(alg -> observed[0] = alg);
            if (switcher.getSelectedAlgorithm() != CryptoAlgorithm.AES) {
                throw new AssertionError("Default algorithm should be AES");
            }
            switcher.selectAlgorithm(CryptoAlgorithm.IDEA, true);
            if (observed[0] != CryptoAlgorithm.IDEA || switcher.getSelectedAlgorithm() != CryptoAlgorithm.IDEA) {
                throw new AssertionError("One-click switch to IDEA failed");
            }
            switcher.selectAlgorithm(CryptoAlgorithm.DES, true);
            if (observed[0] != CryptoAlgorithm.DES || switcher.getSelectedAlgorithm() != CryptoAlgorithm.DES) {
                throw new AssertionError("One-click switch to DES failed");
            }

            KeyPanel keyPanel = new KeyPanel((msg, err) -> {});
            TextCryptoPanel textPanel = new TextCryptoPanel(
                    new CryptoService(),
                    switcher::getSelectedAlgorithm,
                    keyPanel::getPassphrase,
                    (msg, err) -> {}
            );
            FileCryptoPanel filePanel = new FileCryptoPanel(
                    new CryptoService(),
                    switcher::getSelectedAlgorithm,
                    keyPanel::getPassphrase,
                    (msg, err) -> {}
            );
            Theme.scaleFonts(switcher, true);
            Theme.scaleFonts(keyPanel, true);
            Theme.scaleFonts(textPanel, true);
            Theme.scaleFonts(filePanel, true);
        });
        System.out.println("GUI SMOKE TEST PASSED.");
    }
}
