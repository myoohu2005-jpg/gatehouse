#!/usr/bin/env sh
# Builds ledger-verify.jar. Needs a JDK 11 or newer. Runs on any Java 11+ runtime.
set -e
cd "$(dirname "$0")"
rm -rf out && mkdir -p out ../bin
javac --release 11 -Xlint:all -d out src/gatehouse/LedgerVerify.java
printf 'Main-Class: gatehouse.LedgerVerify\n' > out/MANIFEST.MF
jar cfm ../bin/ledger-verify.jar out/MANIFEST.MF -C out gatehouse
rm -rf out
echo "built bin/ledger-verify.jar"
