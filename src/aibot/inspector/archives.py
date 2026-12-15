"""Archive inspection with zip-bomb limits. Members are read, never executed."""

from __future__ import annotations

import tarfile
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

from aibot.inspector.heuristics import Hit


@dataclass
class ArchiveLimits:
    max_files: int = 1000
    max_total_uncompressed: int = 100_000_000
    max_ratio: float = 100.0
    max_member: int = 50_000_000


def inspect_archive(data: bytes, filename: str, limits: ArchiveLimits | None = None) -> list[Hit]:
    limits = limits or ArchiveLimits()
    suffix = Path(filename).suffix.lower()
    if data.startswith(b"PK\x03\x04") or suffix == ".zip":
        return _zip(data, limits)
    if suffix in {".tar", ".gz", ".tgz", ".bz2"} or data.startswith(b"\x1f\x8b"):
        return _tar(data, limits)
    return []


def _zip(data: bytes, limits: ArchiveLimits) -> list[Hit]:
    hits: list[Hit] = []
    try:
        archive = zipfile.ZipFile(BytesIO(data))
    except zipfile.BadZipFile:
        return hits
    total = 0
    with archive:
        infos = archive.infolist()
        if len(infos) > limits.max_files:
            return [Hit("archive", "danger", f"Archive has {len(infos)} members, over the limit")]
        for info in infos:
            name = info.filename
            if name.startswith("/") or ".." in Path(name).parts:
                hits.append(Hit("archive", "danger", f"Archive path escapes its folder: {name}"))
            total += max(0, info.file_size)
            if info.file_size > limits.max_member or total > limits.max_total_uncompressed:
                hits.append(
                    Hit(
                        "archive",
                        "danger",
                        "Archive expands past the size limit (possible zip bomb)",
                    )
                )
                break
            if (
                info.compress_size
                and info.file_size / max(info.compress_size, 1) > limits.max_ratio
            ):
                hits.append(
                    Hit("archive", "danger", f"Compression ratio for {name} looks like a zip bomb")
                )
                break
    return hits


def _tar(data: bytes, limits: ArchiveLimits) -> list[Hit]:
    hits: list[Hit] = []
    try:
        archive = tarfile.open(fileobj=BytesIO(data), mode="r:*")
    except tarfile.TarError:
        return hits
    total = 0
    count = 0
    with archive:
        for member in archive:
            count += 1
            if count > limits.max_files:
                hits.append(Hit("archive", "danger", "Archive has too many members"))
                break
            name = member.name
            if name.startswith("/") or ".." in Path(name).parts:
                hits.append(Hit("archive", "danger", f"Archive path escapes its folder: {name}"))
            if member.issym() or member.islnk():
                hits.append(Hit("archive", "danger", f"Archive contains a link: {name}"))
            total += max(0, member.size)
            if total > limits.max_total_uncompressed:
                hits.append(Hit("archive", "danger", "Archive expands past the size limit"))
                break
    return hits
