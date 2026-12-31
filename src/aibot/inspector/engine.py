"""Inspect a file without executing it and quarantine dangerous results."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from aibot.crypto import AesGcmCipher
from aibot.inspector.archives import ArchiveLimits, inspect_archive
from aibot.inspector.heuristics import (
    Hit,
    binary_heuristics,
    document_heuristics,
    package_heuristics,
    typosquat_package,
    url_reputation,
)
from aibot.inspector.magic import detect_kind, extension_mismatch
from aibot.inspector.signatures import (
    checksum_hits,
    clamav_scan,
    discover_checksum,
    sha256_bytes,
    signature_hits,
)
from aibot.inspector.yara_lite import load_rule_dir, match_rules
from aibot.redaction import Redactor

VERDICT = {"danger": "Dangerous", "caution": "Caution", "info": "Safe", "safe": "Safe"}


class InspectionError(Exception):
    pass


@dataclass
class Inspector:
    quarantine_dir: Path
    cipher: AesGcmCipher
    redactor: Redactor
    clamscan_bin: str = ""
    max_bytes: int = 32_000_000

    def __post_init__(self) -> None:
        self.rules = load_rule_dir(Path(__file__).resolve().parent / "rules")

    def inspect_path(
        self,
        path: Path,
        *,
        expected_sha256: str | None = None,
        source_url: str | None = None,
        vt_api_key: str = "",
        vt_upload: bool = False,
        http_client: httpx.Client | None = None,
        limits: ArchiveLimits | None = None,
        package_name: str = "",
    ) -> dict[str, Any]:
        if not path.is_file():
            raise InspectionError("file does not exist")
        if path.stat().st_size > self.max_bytes:
            raise InspectionError("file is larger than the inspection limit")
        data = path.read_bytes()
        return self.inspect_bytes(
            data,
            filename=path.name,
            path=path,
            expected_sha256=expected_sha256,
            source_url=source_url,
            vt_api_key=vt_api_key,
            vt_upload=vt_upload,
            http_client=http_client,
            limits=limits,
            package_name=package_name,
        )

    def inspect_bytes(
        self,
        data: bytes,
        *,
        filename: str,
        path: Path | None = None,
        expected_sha256: str | None = None,
        source_url: str | None = None,
        vt_api_key: str = "",
        vt_upload: bool = False,
        http_client: httpx.Client | None = None,
        limits: ArchiveLimits | None = None,
        package_name: str = "",
    ) -> dict[str, Any]:
        if len(data) > self.max_bytes:
            raise InspectionError("file is larger than the inspection limit")
        filename = self.redactor.scrub(filename)
        if vt_upload and not vt_api_key:
            raise InspectionError("VirusTotal upload requires an API key and explicit consent")
        digest = sha256_bytes(data)
        findings: list[Hit] = []
        findings.extend(checksum_hits(digest, expected_sha256, discover_checksum(path)))
        mismatch = extension_mismatch(filename, data)
        if mismatch:
            findings.append(Hit("extension", "caution", mismatch))
        kind = detect_kind(data)
        for rule in match_rules(data, self.rules):
            severity = "danger" if rule.severity == "danger" else "caution"
            findings.append(Hit("yara", severity, f"YARA rule {rule.name} matched"))
        if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in data:
            findings.append(Hit("eicar", "danger", "EICAR antivirus test string detected"))
        findings.extend(binary_heuristics(data, kind))
        findings.extend(document_heuristics(data, filename))
        findings.extend(package_heuristics(data, filename))
        findings.extend(inspect_archive(data, filename, limits))
        findings.extend(signature_hits(path, data))
        findings.extend(clamav_scan(path, self.clamscan_bin))
        findings.extend(url_reputation(source_url or ""))
        if package_name:
            findings.extend(typosquat_package(package_name))
        findings.extend(self._virustotal(digest, data, vt_api_key, vt_upload, http_client))
        verdict = _verdict(findings)
        quarantined = False
        quarantine_path = ""
        if verdict == "Dangerous":
            quarantine_path = str(self._quarantine(data, filename, digest))
            quarantined = True
            if path is not None:
                _neutralize(path, digest)
        report = {
            "id": uuid.uuid4().hex,
            "filename": filename,
            "sha256": digest,
            "verdict": verdict,
            "quarantined": quarantined,
            "quarantine_path": quarantine_path,
            "findings": [
                {
                    "check": hit.check,
                    "severity": hit.severity,
                    "message": self.redactor.scrub(hit.message),
                }
                for hit in findings
            ],
        }
        return report

    def _quarantine(self, data: bytes, filename: str, digest: str) -> Path:
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.chmod(0o700)
        blob = self.cipher.encrypt_bytes(data)
        dest = self.quarantine_dir / f"{digest}.bin"
        dest.write_bytes(blob)
        dest.chmod(0o600)
        meta = {
            "filename": filename,
            "sha256": digest,
            "note": "Encrypted quarantine. The sample was not executed.",
        }
        sidecar = self.quarantine_dir / f"{digest}.json"
        sidecar.write_text(json.dumps(meta), encoding="utf-8")
        sidecar.chmod(0o600)
        return dest

    def _virustotal(
        self,
        digest: str,
        data: bytes,
        api_key: str,
        upload: bool,
        http_client: httpx.Client | None,
    ) -> list[Hit]:
        if not api_key:
            return [
                Hit(
                    "virustotal", "info", "VirusTotal hash lookup skipped; no API key is configured"
                )
            ]
        if upload:
            return self._vt_request(digest, data, api_key, True, http_client)
        return self._vt_request(digest, b"", api_key, False, http_client)

    def _vt_request(
        self,
        digest: str,
        data: bytes,
        api_key: str,
        upload: bool,
        http_client: httpx.Client | None,
    ) -> list[Hit]:
        headers = {"x-apikey": api_key}
        client = http_client or httpx.Client(timeout=30)
        close = http_client is None
        try:
            if upload:
                if not data:
                    return [
                        Hit(
                            "virustotal", "info", "Upload skipped because the file bytes were empty"
                        )
                    ]
                response = client.post(
                    "https://www.virustotal.com/api/v3/files",
                    headers=headers,
                    files={"file": ("sample.bin", data)},
                )
                if response.status_code >= 400:
                    return [Hit("virustotal", "caution", "VirusTotal upload was rejected")]
                return [
                    Hit("virustotal", "info", "File uploaded to VirusTotal with explicit consent")
                ]
            response = client.get(
                f"https://www.virustotal.com/api/v3/files/{digest}",
                headers=headers,
            )
            if response.status_code == 404:
                return [
                    Hit(
                        "virustotal",
                        "info",
                        "Hash was not known to VirusTotal. The file was not uploaded.",
                    )
                ]
            if response.status_code >= 400:
                return [Hit("virustotal", "info", "VirusTotal hash lookup failed")]
            payload = response.json()
            stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = int(stats.get("malicious", 0) or 0)
            if malicious >= 3:
                return [
                    Hit(
                        "virustotal",
                        "danger",
                        f"VirusTotal reports {malicious} malicious detections for this hash",
                    )
                ]
            return [
                Hit(
                    "virustotal",
                    "info",
                    "VirusTotal hash lookup did not cross the malicious threshold",
                )
            ]
        except httpx.HTTPError:
            return [Hit("virustotal", "info", "VirusTotal could not be reached")]
        finally:
            if close:
                client.close()


def _verdict(findings: list[Hit]) -> str:
    if any(item.severity == "danger" for item in findings):
        return "Dangerous"
    if any(item.severity == "caution" for item in findings):
        return "Caution"
    return "Safe"


def _neutralize(path: Path, digest: str) -> None:
    note = (
        "AI-Bot quarantined this file. It was not executed.\n"
        f"SHA-256: {digest}\n"
        "The encrypted original is in the local quarantine folder.\n"
    )
    path.write_text(note, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        return
