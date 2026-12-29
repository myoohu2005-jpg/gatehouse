# Portable Python (optional)

Gatehouse uses only Python's standard library. If the computer you plug the drive into has
no Python, put a portable copy here and the launchers will use it first:

- Windows: unzip the "Windows embeddable package (64-bit)" from python.org into `runtime/python/`
  so that `runtime/python/python.exe` exists. Then open `runtime/python/python3XX._pth` and
  add a line containing `..\..` so Gatehouse's folders are found.
- macOS / Linux: a relocatable build such as python-build-standalone, unpacked so that
  `runtime/python/bin/python3` exists.

About 15-40 MB, which leaves most of a 8 GB drive free.
