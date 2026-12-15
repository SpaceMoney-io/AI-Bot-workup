"""Publisher checksums and code signatures. Verifiers are invoked read-only."""

from __future__ import annotations

import hashlib
import platform
import re
import shutil
import subprocess
from pathlib import Path

from aibot.inspector.heuristics import Hit
from aibot.inspector.magic import detect_kind

_HEX = re.compile(r"\b([a-fA-F0-9]{64})\b")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def discover_checksum(path: Path | None) -> str | None:
    if path is None or not path.exists():
        return None
    sibling = Path(str(path) + ".sha256")
    if sibling.is_file():
        match = _HEX.search(sibling.read_text(encoding="utf-8", errors="ignore"))
        if match:
            return match.group(1).lower()
    sums = path.parent / "SHA256SUMS"
    if sums.is_file():
        for line in sums.read_text(encoding="utf-8", errors="ignore").splitlines():
            match = _HEX.search(line)
            if match and path.name in line:
                return match.group(1).lower()
    return None


def checksum_hits(actual: str, expected: str | None, discovered: str | None) -> list[Hit]:
    published = (expected or discovered or "").lower() or None
    if published is None:
        return [
            Hit("checksum", "info", "No publisher checksum was supplied or found beside the file")
        ]
    if published == actual:
        source = "supplied checksum" if expected else "checksum file beside the download"
        return [Hit("checksum", "info", f"SHA-256 matches the {source}")]
    return [Hit("checksum", "danger", "SHA-256 does not match the publisher checksum")]


def signature_hits(path: Path | None, data: bytes) -> list[Hit]:
    hits: list[Hit] = []
    kind = detect_kind(data)
    if path is not None:
        hits.extend(_detached(path))
    if kind not in {"pe", "elf", "macho"}:
        return hits
    system = platform.system()
    if system == "Windows":
        hits.extend(_authenticode(path))
    elif system == "Darwin":
        hits.extend(_codesign(path))
    else:
        hits.append(
            Hit(
                "signature",
                "info",
                "Authenticode and codesign run on Windows and macOS respectively",
            )
        )
    if not any(
        hit.check == "signature" and hit.severity == "info" and "valid" in hit.message.lower()
        for hit in hits
    ):
        if not any(hit.check == "gpg" for hit in hits):
            hits.append(
                Hit(
                    "signature",
                    "caution",
                    "No verified code signature was found for this executable",
                )
            )
    return hits


def _detached(path: Path) -> list[Hit]:
    hits: list[Hit] = []
    asc = Path(str(path) + ".asc")
    if not asc.is_file():
        asc = path.with_suffix(path.suffix + ".sig")
    if asc.is_file():
        gpg = shutil.which("gpg")
        if gpg is None:
            hits.append(
                Hit("gpg", "caution", "A detached signature is present but gpg is not installed")
            )
        else:
            result = _run([gpg, "--verify", str(asc), str(path)])
            if result == 0:
                hits.append(Hit("gpg", "info", "GPG signature verified"))
            else:
                hits.append(Hit("gpg", "danger", "GPG signature did not verify"))
    cosign = shutil.which("cosign")
    bundle = path.with_suffix(path.suffix + ".sigstore")
    if cosign and bundle.is_file():
        result = _run([cosign, "verify-blob", "--bundle", str(bundle), str(path)])
        if result == 0:
            hits.append(Hit("sigstore", "info", "Sigstore bundle verified"))
        else:
            hits.append(Hit("sigstore", "danger", "Sigstore verification failed"))
    return hits


def _authenticode(path: Path | None) -> list[Hit]:
    if path is None:
        return [Hit("signature", "info", "Authenticode needs a filesystem path")]
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if powershell is None:
        return [Hit("signature", "info", "PowerShell is not available for Authenticode")]
    script = f"(Get-AuthenticodeSignature -FilePath '{path}').Status"
    result = _run([powershell, "-NoProfile", "-Command", script])
    if result == 0:
        return [
            Hit("signature", "info", "Authenticode status was queried without launching the file")
        ]
    return [Hit("signature", "caution", "Authenticode query failed")]


def _codesign(path: Path | None) -> list[Hit]:
    if path is None or shutil.which("codesign") is None:
        return [Hit("signature", "info", "codesign is not available")]
    status = _run(["codesign", "--verify", "--verbose=2", str(path)])
    if status == 0:
        return [Hit("signature", "info", "codesign signature is valid")]
    return [Hit("signature", "danger", "codesign rejected the signature")]


def _run(argv: list[str]) -> int:
    if argv and Path(argv[0]).name not in {
        "gpg",
        "cosign",
        "codesign",
        "powershell",
        "pwsh",
        "clamscan",
        "yara",
    }:
        raise RuntimeError("inspector refused to execute the sample")
    try:
        completed = subprocess.run(argv, capture_output=True, timeout=30, check=False, shell=False)
    except (OSError, subprocess.TimeoutExpired):
        return 1
    return completed.returncode


def clamav_scan(path: Path | None, binary: str) -> list[Hit]:
    if path is None:
        return []
    program = binary or shutil.which("clamscan") or ""
    if not program:
        return [
            Hit("clamav", "info", "ClamAV is not installed; built-in signatures were still applied")
        ]
    status = _run([program, "--no-summary", str(path)])
    if status == 1:
        return [Hit("clamav", "danger", "ClamAV reported a finding")]
    if status == 0:
        return [Hit("clamav", "info", "ClamAV reported no finding")]
    return [Hit("clamav", "info", "ClamAV scan did not complete")]
