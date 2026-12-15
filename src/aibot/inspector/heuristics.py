"""Static heuristics. These read bytes; they do not run the sample."""

from __future__ import annotations

import json
import math
import re
import zipfile
from collections import Counter
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

HIGH_APIS = (
    b"WriteProcessMemory",
    b"CreateRemoteThread",
    b"NtUnmapViewOfSection",
    b"VirtualAllocEx",
)
MED_APIS = (
    b"VirtualAlloc",
    b"URLDownloadToFile",
    b"WinExec",
    b"ShellExecute",
    b"CreateRemoteThread",
)

POPULAR_PACKAGES = {
    "requests",
    "numpy",
    "pandas",
    "flask",
    "django",
    "fastapi",
    "cryptography",
    "pillow",
    "boto3",
    "pytest",
    "setuptools",
    "wheel",
    "pip",
    "urllib3",
    "certifi",
    "charset-normalizer",
    "idna",
    "typing-extensions",
    "pydantic",
    "httpx",
    "aiohttp",
    "sqlalchemy",
    "click",
    "rich",
    "black",
    "mypy",
    "ruff",
    "uvicorn",
    "gunicorn",
    "celery",
    "redis",
    "pyyaml",
    "jinja2",
    "react",
    "react-dom",
    "next",
    "express",
    "lodash",
    "axios",
    "webpack",
    "typescript",
    "vue",
    "vite",
    "eslint",
    "prettier",
    "commander",
    "chalk",
    "debug",
    "moment",
    "uuid",
}

POPULAR_DOMAINS = {
    "pypi.org",
    "files.pythonhosted.org",
    "github.com",
    "objects.githubusercontent.com",
    "npmjs.com",
    "registry.npmjs.org",
    "microsoft.com",
    "apple.com",
    "google.com",
    "ubuntu.com",
    "debian.org",
    "kernel.org",
    "python.org",
    "nodejs.org",
}

HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})


@dataclass
class Hit:
    check: str
    severity: str
    message: str


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def binary_heuristics(data: bytes, kind: str | None) -> list[Hit]:
    hits: list[Hit] = []
    if kind not in {"pe", "elf", "macho"}:
        return hits
    high = [name.decode() for name in HIGH_APIS if name in data]
    med = [name.decode() for name in MED_APIS if name in data and name.decode() not in high]
    if len(high) >= 2:
        hits.append(
            Hit(
                "imports",
                "danger",
                "Executable references multiple process-injection APIs: " + ", ".join(high),
            )
        )
    elif high or len(med) >= 2:
        names = ", ".join(high + med)
        hits.append(Hit("imports", "caution", f"Executable references sensitive APIs: {names}"))
    if len(data) >= 4096 and shannon_entropy(data) >= 7.2:
        hits.append(
            Hit("entropy", "caution", "High entropy suggests a packer or encrypted payload")
        )
    return hits


def document_heuristics(data: bytes, filename: str) -> list[Hit]:
    hits: list[Hit] = []
    suffix = Path(filename).suffix.lower()
    if data.startswith(b"%PDF"):
        if b"/JavaScript" in data or b"/JS " in data or b"/Launch" in data:
            hits.append(Hit("pdf", "danger", "PDF contains JavaScript or a launch action"))
        elif b"/OpenAction" in data or b"/AA" in data:
            hits.append(Hit("pdf", "caution", "PDF contains an automatic action"))
        if b"/EmbeddedFile" in data:
            hits.append(Hit("pdf", "caution", "PDF contains an embedded file"))
    if suffix in {".doc", ".xls", ".ppt"} and (
        b"AutoOpen" in data or b"_VBA_PROJECT" in data or b"Macros" in data
    ):
        hits.append(Hit("macro", "danger", "Legacy Office document appears to contain macros"))
    if data.startswith(b"PK\x03\x04") and suffix in {".docx", ".xlsx", ".pptx", ".zip"}:
        hits.extend(_office_zip(data))
    scriptish = suffix in {
        ".py",
        ".sh",
        ".ps1",
        ".js",
        ".txt",
        ".bat",
        ".command",
    } or data.startswith(b"#!")
    if scriptish:
        hits.extend(_script_hits(data))
    return hits


def _office_zip(data: bytes) -> list[Hit]:
    hits: list[Hit] = []
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            names = archive.namelist()
    except zipfile.BadZipFile:
        return hits
    if any(name.lower().endswith("vbaproject.bin") for name in names):
        hits.append(Hit("macro", "danger", "Office document contains a VBA project"))
    return hits


def _script_hits(data: bytes) -> list[Hit]:
    hits: list[Hit] = []
    text = data[:200_000]
    patterns = (
        (
            rb"base64\.b64decode\(.{0,200}\)[\s\S]{0,80}\bexec\b",
            "Python executes a decoded payload",
        ),
        (rb"eval\(\s*base64", "Script evaluates decoded content"),
        (rb"Invoke-Expression", "PowerShell Invoke-Expression"),
        (rb"FromBase64String", "PowerShell decodes base64"),
        (rb"curl[^\n]{0,80}\|\s*(sh|bash)", "Pipe remote content into a shell"),
        (rb"wget[^\n]{0,80}\|\s*(sh|bash)", "Pipe remote content into a shell"),
    )
    for pattern, message in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            hits.append(Hit("script", "danger", message))
    return hits


def package_heuristics(data: bytes, filename: str) -> list[Hit]:
    hits: list[Hit] = []
    suffix = Path(filename).suffix.lower()
    if suffix == ".json" or filename == "package.json":
        hits.extend(_npm(data))
    if filename in {"setup.py", "setup.cfg"} or suffix == ".py" and b"setup(" in data[:8000]:
        hits.extend(_pip(data))
    if data.startswith(b"PK\x03\x04"):
        hits.extend(_archive_packages(data))
    return hits


def _npm(data: bytes) -> list[Hit]:
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return []
    scripts = parsed.get("scripts") if isinstance(parsed, dict) else None
    if not isinstance(scripts, dict):
        return []
    hits: list[Hit] = []
    for hook in ("preinstall", "install", "postinstall"):
        if hook in scripts:
            body = str(scripts[hook])
            severity = (
                "danger"
                if re.search(r"base64|eval|curl|wget|powershell", body, re.I)
                else "caution"
            )
            hits.append(Hit("npm_hook", severity, f"package.json defines a {hook} script"))
    name = str(parsed.get("name", "")) if isinstance(parsed, dict) else ""
    if name:
        hits.extend(typosquat_package(name))
    return hits


def _pip(data: bytes) -> list[Hit]:
    text = data.decode("utf-8", errors="ignore")
    if re.search(r"\b(os\.system|subprocess|exec|eval)\b", text):
        return [Hit("pip_hook", "caution", "Python packaging script invokes a shell or exec")]
    return []


def _archive_packages(data: bytes) -> list[Hit]:
    hits: list[Hit] = []
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.file_size > 256_000:
                    continue
                name = Path(info.filename).name
                if name not in {"package.json", "setup.py"}:
                    continue
                payload = archive.read(info)
                hits.extend(package_heuristics(payload, name))
    except zipfile.BadZipFile:
        return []
    return hits


def levenshtein(left: str, right: str) -> int:
    if abs(len(left) - len(right)) > 3:
        return 9
    previous = list(range(len(right) + 1))
    for i, char_left in enumerate(left, start=1):
        current = [i]
        for j, char_right in enumerate(right, start=1):
            insert = current[j - 1] + 1
            delete = previous[j] + 1
            replace = previous[j - 1] + (char_left != char_right)
            current.append(min(insert, delete, replace))
        previous = current
    return previous[-1]


def typosquat_package(name: str) -> list[Hit]:
    cleaned = name.strip().lower()
    if cleaned in POPULAR_PACKAGES or len(cleaned) < 4:
        return []
    folded = cleaned.translate(HOMOGLYPHS).replace("rn", "m")
    for popular in POPULAR_PACKAGES:
        if levenshtein(cleaned, popular) <= 2 or levenshtein(folded, popular) <= 1:
            return [Hit("typosquat", "caution", f"Package name '{name}' is close to '{popular}'")]
    return []


def url_reputation(url: str) -> list[Hit]:
    if not url:
        return []
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    hits: list[Hit] = []
    if not host:
        return [Hit("url", "caution", "Download URL has no host")]
    try:
        __import__("ipaddress").ip_address(host)
        hits.append(Hit("url", "caution", "Download host is a raw IP address"))
    except ValueError:
        pass
    if "xn--" in host:
        hits.append(Hit("url", "caution", "Download host uses punycode"))
    if parsed.username or parsed.password:
        hits.append(Hit("url", "danger", "Download URL embeds credentials"))
    labels = host.split(".")
    if len(labels) >= 2:
        registered = ".".join(labels[-2:])
        folded = host.translate(HOMOGLYPHS)
        for popular in POPULAR_DOMAINS:
            if host == popular or host.endswith("." + popular):
                return hits
            popular_folded = popular.translate(HOMOGLYPHS)
            if levenshtein(registered, popular) == 1 or levenshtein(folded, popular_folded) == 1:
                hits.append(Hit("url", "caution", f"Download host resembles {popular}"))
                break
    return hits


def as_dict(hit: Hit) -> dict[str, Any]:
    return {"check": hit.check, "severity": hit.severity, "message": hit.message}
