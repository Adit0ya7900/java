#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p out/main
javac -d out/main src/com/sluice/*.java src/com/sluice/crypto/*.java src/com/sluice/ui/*.java
exec java -cp out/main com.sluice.Main
