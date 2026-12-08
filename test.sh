#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p out/main out/test
javac -d out/main src/com/sluice/*.java src/com/sluice/crypto/*.java src/com/sluice/ui/*.java
javac -cp out/main -d out/test test/com/sluice/crypto/CryptoTestSuite.java test/com/sluice/ui/GuiSmokeTest.java
java -cp out/main:out/test com.sluice.crypto.CryptoTestSuite
java -cp out/main:out/test com.sluice.ui.GuiSmokeTest
