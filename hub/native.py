"""Bridges to the native tools, with plain-Python fallbacks so the hub always works.

- sift (C++): picks the binary for this operating system from native/bin/.
- ledger-verify (Java): runs only if a Java runtime is installed.
"""
from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "native" / "bin"


def sift_binary() -> Path | None:
    system, machine = platform.system(), platform.machine().lower()
    name = {
        "Windows": "sift-windows-x64.exe",
        "Linux": "sift-linux-x64",
        "Darwin": "sift-macos-arm64" if machine in ("arm64", "aarch64") else "sift-macos-x64",
    }.get(system)
    path = BIN / name if name else None
    return path if path and path.exists() else None


def run_sift(files: list[Path], watchlist: Path | None = None) -> dict:
    binary = sift_binary()
    if binary:
        cmd = [str(binary), "--max-items", "25"]
        if watchlist:
            cmd += ["--watchlist", str(watchlist)]
        cmd += [str(f) for f in files]
        try:
            if not binary.suffix and hasattr(binary, "chmod"):
                binary.chmod(0o755)  # USB file systems can drop the executable bit
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
            if out.stdout.strip():
                result = json.loads(out.stdout)
                result["engine"] = f"C++ ({binary.name})"
                return result
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
    result = _python_sift(files)
    result["engine"] = "Python fallback (no sift binary for this system)"
    return result


_IP = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w]|\.\d)")
_URL = re.compile(r"https?://[^\s\"'<>)\],\\]+", re.I)
_HASH = re.compile(r"(?<![0-9A-Za-z])(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})(?![0-9A-Za-z])")


def _python_sift(files: list[Path]) -> dict:
    t0 = time.perf_counter()
    counts: dict[str, dict] = {"ipv4": {}, "urls": {}, "hashes": {}}
    lines = size = 0
    for f in files:
        for n, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            lines += 1
            size += len(line) + 1
            for key, rx in (("ipv4", _IP), ("urls", _URL), ("hashes", _HASH)):
                for v in rx.findall(line):
                    item = counts[key].setdefault(v, {"value": v, "count": 0, "first_seen": f"{f}:{n}"})
                    item["count"] += 1
    result = {"files": [str(f) for f in files], "errors": [], "lines": lines, "bytes": size,
              "milliseconds": round((time.perf_counter() - t0) * 1000, 2)}
    for key, d in counts.items():
        items = sorted(d.values(), key=lambda x: -x["count"])
        result[key] = {"unique": len(items), "items": items[:25]}
    for key in ("encoded_powershell", "lolbins", "watchlist"):
        result[key] = {"unique": 0, "items": [], "note": "only the C++ engine checks this"}
    return result


def java_available() -> bool:
    return shutil.which("java") is not None and (BIN / "ledger-verify.jar").exists()


def run_java_verify(mode: str, path: Path) -> dict:
    if not java_available():
        return {"ok": None, "problem": "Java is not installed on this computer, so the independent check was skipped."}
    try:
        out = subprocess.run(["java", "-jar", str(BIN / "ledger-verify.jar"), mode, str(path)],
                             capture_output=True, text=True, timeout=120, check=False)
        line = next((ln for ln in out.stdout.splitlines() if ln.startswith("{")), "")
        return json.loads(line) if line else {"ok": None, "problem": out.stderr.strip()[-300:]}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {"ok": None, "problem": str(exc)}
