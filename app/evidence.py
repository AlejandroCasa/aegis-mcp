"""Offline-verifiable compliance evidence bundle (deterministic ``.zip``).

``build_evidence_bundle`` packages everything an auditor needs to verify the
Aegis-MCP audit trail without network access to the gateway:

* ``ledger_entries.json``: the full, ordered ``AuditEntry`` chain, so the v1
  and v2 SHA-256 links and the RFC 6962 Merkle leaves can be recomputed;
* ``checkpoints.json``: every Ed25519 Signed Tree Head (public key,
  signature, root hash, tree size and checkpoint chaining);
* ``events.ocsf.jsonl``: OCSF 1.3.0 API Activity events (optionally only one
  agent's events; Merkle leaf indexes still refer to the full chain);
* ``manifest.json``: format version, export time, counts, the server-side
  chain verification and policy status, and the SHA-256 digest of every
  other file.

The archive is byte-for-byte deterministic for identical inputs: members are
written in a fixed order with a constant timestamp and permissions, and JSON
is serialized with sorted keys. Verify it with
``uv run python -m scripts.verify_ledger --bundle aegis-evidence-bundle.zip``.
"""

import hashlib
import io
import json
import zipfile
from collections.abc import Sequence
from typing import Any

from app.merkle import SignedTreeHead
from app.ocsf import OCSF_VERSION, TAMPER_EVIDENCE, ocsf_lines
from app.schemas import AuditEntry, ChainVerificationResponse, PolicyStatus

BUNDLE_FORMAT = "aegis-evidence-bundle/v1"
BUNDLE_FORMAT_VERSION = 1
BUNDLE_FILENAME = "aegis-evidence-bundle.zip"
ZIP_MEDIA_TYPE = "application/zip"

MANIFEST_FILE = "manifest.json"
ENTRIES_FILE = "ledger_entries.json"
OCSF_FILE = "events.ocsf.jsonl"
CHECKPOINTS_FILE = "checkpoints.json"
DATA_FILES = (ENTRIES_FILE, CHECKPOINTS_FILE, OCSF_FILE)

_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)
_FILE_MODE = 0o100644 << 16


def _json_bytes(document: Any) -> bytes:
    """Stable, human-readable JSON (sorted keys, trailing newline)."""
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def sha256_file_digest(data: bytes) -> str:
    """Hex SHA-256 of a bundled file's bytes."""
    return hashlib.sha256(data).hexdigest()


def _data_files(
    entries: Sequence[AuditEntry],
    checkpoints: Sequence[SignedTreeHead],
    agent_id: str | None,
) -> dict[str, bytes]:
    """Serialized payload files keyed by archive member name."""
    ocsf = "".join(ocsf_lines(entries, checkpoints, agent_id)).encode("utf-8")
    return {
        ENTRIES_FILE: _json_bytes([entry.model_dump(mode="json") for entry in entries]),
        CHECKPOINTS_FILE: _json_bytes([item.as_dict() for item in checkpoints]),
        OCSF_FILE: ocsf,
    }


def build_manifest(
    files: dict[str, bytes],
    *,
    exported_at: str,
    entry_count: int,
    checkpoint_count: int,
    chain_verification: ChainVerificationResponse,
    policy_status: PolicyStatus,
    agent_id: str | None,
) -> dict[str, Any]:
    """Manifest describing the bundle and pinning each file's SHA-256."""
    ocsf_events = files[OCSF_FILE].count(b"\n")
    return {
        "format": BUNDLE_FORMAT,
        "format_version": BUNDLE_FORMAT_VERSION,
        "exported_at": exported_at,
        "agent_id_filter": agent_id,
        "entry_count": entry_count,
        "checkpoint_count": checkpoint_count,
        "ocsf_event_count": ocsf_events,
        "ocsf_version": OCSF_VERSION,
        "hash_algorithm": "SHA-256",
        "tamper_evidence": TAMPER_EVIDENCE,
        "chain_verification": chain_verification.model_dump(mode="json"),
        "policy_status": policy_status.model_dump(mode="json"),
        "files": {
            name: {"sha256": sha256_file_digest(data), "bytes": len(data)}
            for name, data in sorted(files.items())
        },
    }


def _write_member(archive: zipfile.ZipFile, name: str, data: bytes) -> None:
    """Write one member with a fixed timestamp and permissions."""
    info = zipfile.ZipInfo(name, date_time=_ZIP_EPOCH)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = _FILE_MODE
    archive.writestr(info, data)


def build_evidence_bundle(
    entries: Sequence[AuditEntry],
    checkpoints: Sequence[SignedTreeHead],
    *,
    chain_verification: ChainVerificationResponse,
    policy_status: PolicyStatus,
    exported_at: str,
    agent_id: str | None = None,
) -> bytes:
    """Return the deterministic ``.zip`` evidence bundle as bytes.

    ``entries`` must be the full ledger chain in order (the agent filter only
    narrows the OCSF events) so the chain and Merkle roots stay verifiable.
    """
    files = _data_files(entries, checkpoints, agent_id)
    manifest = build_manifest(
        files,
        exported_at=exported_at,
        entry_count=len(entries),
        checkpoint_count=len(checkpoints),
        chain_verification=chain_verification,
        policy_status=policy_status,
        agent_id=agent_id,
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        _write_member(archive, MANIFEST_FILE, _json_bytes(manifest))
        for name in DATA_FILES:
            _write_member(archive, name, files[name])
    return buffer.getvalue()
