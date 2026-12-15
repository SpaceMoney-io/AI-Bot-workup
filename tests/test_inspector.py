from __future__ import annotations

import os
from pathlib import Path

from aibot.crypto import AesGcmCipher
from aibot.inspector.engine import Inspector
from aibot.redaction import Redactor

EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _inspector(tmp_path: Path) -> Inspector:
    return Inspector(
        quarantine_dir=tmp_path / "quarantine",
        cipher=AesGcmCipher(os.urandom(32)),
        redactor=Redactor(),
    )


def test_eicar_is_quarantined(tmp_path: Path) -> None:
    inspector = _inspector(tmp_path)
    sample = tmp_path / "eicar.txt"
    sample.write_text(EICAR, encoding="utf-8")
    report = inspector.inspect_path(sample)
    assert report["verdict"] == "Dangerous"
    assert report["quarantined"] is True
    assert b"EICAR" not in sample.read_bytes()
    blob = Path(report["quarantine_path"]).read_bytes()
    assert b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in inspector.cipher.decrypt_bytes(blob)
    assert any(item["check"] == "eicar" for item in report["findings"])


def test_extension_mismatch_is_flagged(tmp_path: Path) -> None:
    inspector = _inspector(tmp_path)
    sample = tmp_path / "notes.txt"
    sample.write_bytes(b"MZ" + b"\x00" * 32)
    report = inspector.inspect_path(sample)
    assert any(item["check"] == "extension" for item in report["findings"])
    assert report["verdict"] in {"Caution", "Dangerous"}


def test_checksum_mismatch_is_flagged(tmp_path: Path) -> None:
    inspector = _inspector(tmp_path)
    sample = tmp_path / "payload.bin"
    sample.write_bytes(b"not the published bytes")
    report = inspector.inspect_path(sample, expected_sha256="0" * 64)
    assert any(
        item["check"] == "checksum" and item["severity"] == "danger" for item in report["findings"]
    )
    assert report["verdict"] == "Dangerous"
    assert report["quarantined"] is True


def test_virus_total_does_not_upload_without_consent(tmp_path: Path) -> None:
    import httpx

    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.method + " " + str(request.url))
        if request.method == "POST":
            return httpx.Response(500)
        return httpx.Response(404, json={"error": "not found"})

    inspector = _inspector(tmp_path)
    sample = tmp_path / "clean.txt"
    sample.write_text("hello", encoding="utf-8")
    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as http_client:
        report = inspector.inspect_path(
            sample, vt_api_key="test-key", vt_upload=False, http_client=http_client
        )
    assert all(not call.startswith("POST") for call in calls)
    assert any(item["check"] == "virustotal" for item in report["findings"])
    assert report["verdict"] != "Dangerous" or any(
        item["severity"] == "danger" and item["check"] != "virustotal"
        for item in report["findings"]
    )
