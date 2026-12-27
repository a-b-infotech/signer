"""Bump patch version (+1) across all desktop/portal files and promote to final `origin/main`.

Usage:
    python promote_final.py --dry-run   # Preview next version and files without changing anything
    python promote_final.py --no-push   # Bump version + commit locally without pushing
    python promote_final.py             # Bump version, commit allowed files, push to origin/main (and sync dev if present)
"""

from __future__ import annotations

import argparse
from datetime import date
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EXCLUDED_PREFIXES = ("android/", "android\\")
EXCLUDED_NAMES = {
    "setup_drivers.py",
    "ab_infotech_code_signing.pfx",
    "cert_base64.txt",
}


def compute_next_patch_version(current: str) -> str:
    """Increment X.Y.Z -> X.Y.(Z+1)."""
    parts = current.strip().lstrip("v").split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        raise ValueError(f"Expected semantic version X.Y.Z, got: {current!r}")
    major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])
    return f"{major}.{minor}.{patch + 1}"


def replace_exact_once(path: Path, pattern: str, replacement: str, dry_run: bool) -> bool:
    """Replace regex pattern once in file; raise if missing."""
    text = path.read_text(encoding="utf-8")
    new_text, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    if count != 1:
        raise RuntimeError(f"Expected 1 match for {pattern!r} in {path.name}, found {count}")
    if not dry_run:
        path.write_text(new_text, encoding="utf-8", newline="")
    return True


def run_git(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(ROOT), *args],
        text=True,
        capture_output=True,
        check=check,
    )


def allowed_changed_paths() -> list[str]:
    """Return tracked/untracked changed paths excluding android/, setup_drivers.py, and private keys."""
    st = run_git("status", "--porcelain")
    paths: list[str] = []
    for line in st.stdout.splitlines():
        if not line.strip():
            continue
        raw = line[3:].strip().strip('"')
        norm = raw.replace("\\", "/")
        if norm.startswith(EXCLUDED_PREFIXES) or Path(norm).name in EXCLUDED_NAMES:
            continue
        if Path(norm).suffix.lower() in {".pfx", ".p12", ".exe", ".apk", ".idsig"}:
            continue
        paths.append(raw)
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description="Auto-increment version (+1) and promote to final origin/main.")
    parser.add_argument("--dry-run", action="store_true", help="Show version bump and file plan without modifying files or git.")
    parser.add_argument("--no-push", action="store_true", help="Update files and commit locally without pushing.")
    args = parser.parse_args()

    ver_file = ROOT / "version.json"
    ver_data = json.loads(ver_file.read_text(encoding="utf-8"))
    old_ver = str(ver_data["version"])
    new_ver = compute_next_patch_version(old_ver)
    today_str = date.today().isoformat()
    print(f"Version bump: {old_ver} -> {new_ver} (release_date -> {today_str})")

    targets = [
        (ROOT / "version.json", r'"version":\s*"[^"]+"', f'"version": "{new_ver}"'),
        (ROOT / "version.json", r'"release_date":\s*"[^"]+"', f'"release_date": "{today_str}"'),
        (ROOT / "installer.iss", r'^#define MyAppVersion "[^"]+"', f'#define MyAppVersion "{new_ver}"'),
        (ROOT / "index.html", r'(id="versionBadge">Version\s+)[^<\s]+', rf'\g<1>{new_ver}'),
        (ROOT / "server_windows.py", r'^APP_VERSION\s*=\s*"[^"]+"', f'APP_VERSION = "{new_ver}"'),
        (ROOT / "server_linux.py", r'^APP_VERSION\s*=\s*"[^"]+"', f'APP_VERSION = "{new_ver}"'),
        (ROOT / "server_mac.py", r'^APP_VERSION\s*=\s*"[^"]+"', f'APP_VERSION = "{new_ver}"'),
    ]

    for path, pattern, repl in targets:
        replace_exact_once(path, pattern, repl, dry_run=args.dry_run)
        print(f"  {'[dry-run] ' if args.dry_run else ''}updated {path.name}")

    if args.dry_run:
        print("Dry-run complete. No files modified and no git commands executed.")
        return 0

    stage_paths = allowed_changed_paths()
    if not stage_paths:
        print("No eligible files changed to commit.")
        return 0

    run_git("add", "--", *stage_paths)
    run_git("commit", "-m", f"Release v{new_ver} (promote tested changes to final)")
    print(f"Committed Release v{new_ver}: {stage_paths}")

    if args.no_push:
        print("Skipped push (--no-push).")
        return 0

    push_origin = run_git("push", "origin", "main", check=False)
    if push_origin.returncode != 0:
        print(push_origin.stdout)
        print(push_origin.stderr, file=sys.stderr)
        return push_origin.returncode
    print("Pushed to origin/main (final repo).")

    remotes = run_git("remote", check=False).stdout.split()
    if "dev" in remotes:
        push_dev = run_git("push", "dev", "main", check=False)
        if push_dev.returncode == 0:
            print("Synced dev/main with new final version.")
        else:
            print(f"Warning: could not sync dev/main: {push_dev.stderr.strip()}")

    print("\n" + "=" * 72)
    print("MICROSOFT SECURITY INTELLIGENCE PORTAL SUBMISSION DETAILS")
    print("=" * 72)
    print("Portal URL      : https://www.microsoft.com/en-us/wdsi/filesubmission")
    print("Account Type    : Software developer / Software publisher")
    print("Security Product: Microsoft Defender Antivirus")
    print("Company Name    : A B INFOTECH")
    print("What you believe: Incorrectly detected as PUA (or Incorrectly detected as malware/malicious if blocked as malware)")
    print(f"Release Assets  : Submit BOTH separately from GitHub Release v{new_ver}:")
    print(f"                  1) Abinfo_Signer_Windows_Setup.exe (Installer)")
    print(f"                  2) Abinfo_Signer_Offline.exe (Installed/Standalone App)")
    print("Download Link   : https://github.com/a-b-infotech/signer/releases/latest")
    print("-" * 72)
    print("Additional Information (ready to copy):")
    info_txt = (
        f"Software Name: A B INFOTECH - Unified Digital Signer & PDF Power Suite v{new_ver} "
        f"(Release Date: {today_str}). Official Site: https://a-b-infotech.github.io/signer/ | "
        f"Contact: sales@a-b-infotech.in | +91 7016797720. "
        f"Purpose: Legitimate commercial enterprise utility for PDF digital signing using Indian CCA-licensed "
        f"USB cryptographic hardware tokens (PKCS#11: HYP2003, mToken, ProxKey, ePass2003) and PKCS#12 (.pfx/.p12) "
        f"certificates, plus local PDF OCR, redaction/masking, compression, and merge tools. "
        f"Build & False Positive Context: Packaged cleanly from signed Python source via PyInstaller (onefile/standalone "
        f"Abinfo_Signer_Offline.exe) and Inno Setup (Abinfo_Signer_Windows_Setup.exe), Authenticode-signed with our "
        f"A B INFOTECH code signing certificate. Runs a strictly localhost-bound HTTP API server (127.0.0.1:5000) "
        f"and stores encrypted license metadata locally for token bridge integration. No obfuscation, adware, "
        f"bundlers, telemetry, or unauthorized background persistence. False positive PUA/SmartScreen/Defender flag "
        f"occurs solely due to standard PyInstaller bootloader and localhost port 5000 heuristics. Please analyze and "
        f"whitelist both Abinfo_Signer_Windows_Setup.exe and Abinfo_Signer_Offline.exe SHA-256 hashes for v{new_ver}."
    )
    print(info_txt)
    print(f"(Character count: {len(info_txt)} / 1900)")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
