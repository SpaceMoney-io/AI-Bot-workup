"""Manual updates only. Verify a signature and per-file hashes. No network."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key


class UpdateError(Exception):
    pass


def verify_manifest(
    manifest_path: Path, signature_path: Path, public_key_path: Path
) -> dict[str, object]:
    """Verify an owner-supplied manifest. This function never fetches a URL."""
    manifest_bytes = manifest_path.read_bytes()
    signature = base64.b64decode(signature_path.read_text(encoding="utf-8").strip())
    public_key = load_pem_public_key(public_key_path.read_bytes())
    if not isinstance(public_key, Ed25519PublicKey):
        raise UpdateError("update public key must be Ed25519")
    try:
        public_key.verify(signature, manifest_bytes)
    except InvalidSignature as exc:
        raise UpdateError("update signature did not verify") from exc
    payload = json.loads(manifest_bytes.decode("utf-8"))
    files = payload.get("files")
    if not isinstance(files, dict):
        raise UpdateError("manifest files must be an object of path to sha256")
    root = manifest_path.parent
    mismatches: list[str] = []
    for relative, expected in files.items():
        if not isinstance(relative, str) or not isinstance(expected, str):
            raise UpdateError("malformed manifest entry")
        target = (root / relative).resolve()
        if root.resolve() not in target.parents and target != root.resolve():
            raise UpdateError(f"manifest path escapes the bundle: {relative}")
        if not target.is_file():
            mismatches.append(relative)
            continue
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        if digest != expected.lower():
            mismatches.append(relative)
    return {"ok": not mismatches, "checked": len(files), "mismatches": mismatches}
