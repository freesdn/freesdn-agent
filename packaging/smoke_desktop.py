"""Verify the actual frozen widgets application on disposable build runners."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from appdirs import user_log_dir
from PyInstaller.archive.readers import CArchiveReader


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve()
    if os.name == "nt" and os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("Windows smoke requires a disposable GitHub runner profile")
    archive = CArchiveReader(str(binary))
    forbidden = [
        name for name in archive.toc
        if "qtnetwork" in name.lower()
        or Path(name).name.lower() in {"libssl-3-x64.dll", "libcrypto-3-x64.dll"}
    ]
    if forbidden:
        raise SystemExit(f"Unused Qt TLS runtime remains bundled: {forbidden}")
    report = {
        "passed": False,
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "qt_network_and_extra_tls_absent": True,
        "scope": "Frozen desktop initialization only; no scan or controller connection",
    }
    process = None
    with tempfile.TemporaryDirectory(prefix="freesdn-desktop-smoke-") as temporary:
        root = Path(temporary)
        env = os.environ.copy()
        env["QT_QPA_PLATFORM"] = "offscreen"
        for kind in ("CONFIG", "DATA", "CACHE", "STATE", "RUNTIME"):
            folder = root / kind.lower()
            folder.mkdir(mode=0o700)
            env[f"XDG_{kind}_HOME" if kind != "RUNTIME" else "XDG_RUNTIME_DIR"] = str(folder)
        # appdirs uses Windows Known Folders; this is why Windows is restricted
        # to a disposable runner. Linux logs stay in the isolated XDG profile.
        logs = Path(user_log_dir("FreeSDN Agent", "FreeSDN")) if os.name == "nt" else root / "cache"
        started = time.time()
        try:
            with (root / "console.log").open("w") as output:
                process = subprocess.Popen([str(binary)], env=env, stdout=output, stderr=subprocess.STDOUT)
                for _ in range(150):
                    time.sleep(0.2)
                    if process.poll() is not None:
                        raise RuntimeError(f"Desktop exited before initialization: {process.returncode}")
                    current = [p for p in logs.rglob("*.log") if p.stat().st_mtime >= started]
                    if any("Application initialized successfully" in p.read_text(errors="replace") for p in current):
                        break
                else:
                    raise RuntimeError("Desktop did not initialize its actual main window")
                time.sleep(2)
                if process.poll() is not None:
                    raise RuntimeError("Desktop exited immediately after initialization")
                report["passed"] = True
        except Exception as error:
            report["error"] = str(error)
            print((root / "console.log").read_text(errors="replace"))
            raise
        finally:
            if process is not None and process.poll() is None:
                if os.name == "nt":
                    # The one-file bootloader owns a child which inherits the
                    # console handle. Stop this PID tree before deleting logs.
                    subprocess.run(
                        ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                        check=True, capture_output=True, text=True,
                    )
                else:
                    process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            report["termination_exit"] = process.returncode if process else None
            report["termination_scope"] = "Explicit smoke-test termination; not a graceful-close claim"
            args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
