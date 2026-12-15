"""Magic-byte detection versus the filename extension."""

from __future__ import annotations

from pathlib import Path

MAGIC: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),
    (b"\xfe\xed\xfa\xce", "macho"),
    (b"\xfe\xed\xfa\xcf", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"\xca\xfe\xba\xbe", "macho"),
    (b"#!/", "script"),
]

EXT_KIND = {
    ".pdf": "pdf",
    ".png": "png",
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".gif": "gif",
    ".zip": "zip",
    ".jar": "zip",
    ".whl": "zip",
    ".docx": "zip",
    ".xlsx": "zip",
    ".pptx": "zip",
    ".apk": "zip",
    ".exe": "pe",
    ".dll": "pe",
    ".msi": "pe",
    ".elf": "elf",
    ".so": "elf",
    ".dylib": "macho",
    ".txt": "text",
    ".md": "text",
    ".csv": "text",
    ".json": "text",
    ".py": "script",
    ".sh": "script",
    ".ps1": "script",
    ".js": "script",
    ".html": "text",
    ".htm": "text",
}

EXECUTABLE_KINDS = frozenset({"pe", "elf", "macho"})


def detect_kind(data: bytes) -> str | None:
    for signature, kind in MAGIC:
        if data.startswith(signature):
            return kind
    return None


def expected_kind(filename: str) -> str | None:
    return EXT_KIND.get(Path(filename).suffix.lower())


def extension_mismatch(filename: str, data: bytes) -> str | None:
    detected = detect_kind(data)
    expected = expected_kind(filename)
    if detected is None or expected is None:
        return None
    if detected == expected:
        return None
    if detected == "zip" and expected == "zip":
        return None
    if detected == "script" and expected in {"script", "text"}:
        return None
    return f"extension {Path(filename).suffix or '(none)'} does not match detected type {detected}"
