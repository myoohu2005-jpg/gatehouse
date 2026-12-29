#!/usr/bin/env sh
# Builds sift for Linux (native g++) and, if zig is available, for Windows and macOS.
#   pip install ziglang     # one-time, gives a cross compiler with no other setup
set -e
cd "$(dirname "$0")"
mkdir -p ../bin
FLAGS="-O2 -std=c++17 -Wall -Wextra"
if command -v g++ >/dev/null; then
  g++ $FLAGS -static-libstdc++ -static-libgcc sift.cpp -o ../bin/sift-linux-x64
  echo "built bin/sift-linux-x64"
fi
if python3 -m ziglang version >/dev/null 2>&1; then
  python3 -m ziglang c++ $FLAGS -target x86_64-windows-gnu sift.cpp -o ../bin/sift-windows-x64.exe
  python3 -m ziglang c++ $FLAGS -target aarch64-macos sift.cpp -o ../bin/sift-macos-arm64
  python3 -m ziglang c++ $FLAGS -target x86_64-macos sift.cpp -o ../bin/sift-macos-x64
  rm -f ../bin/*.pdb ../bin/*.lib
  echo "built Windows and macOS binaries"
fi
