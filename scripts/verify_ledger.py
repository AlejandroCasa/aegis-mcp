"""Offline verifier for Aegis-MCP audit ledgers (hash chain + signed Merkle).

Opens the SQLite ledger read-only and checks, without any running service:

1. the full SHA-256 hash chain (legacy ``v1`` and full-payload ``v2`` links,
   no downgrades);
2. every Ed25519 Signed Tree Head: signature (pinned to ``--pubkey`` when
   given), checkpoint chaining (``prev_checkpoint_hash``), monotonic tree
   sizes, and the RFC 6962 Merkle root recomputed from the entry hashes;
3. with ``--entry-id``, the RFC 6962 inclusion proof of that entry against
   the latest signed checkpoint covering it.

With ``--bundle`` it instead verifies an exported compliance evidence bundle
(``GET /api/v1/audit/export/bundle``) with no database at all: the manifest
SHA-256 digest of every file, the full hash chain rebuilt from
``ledger_entries.json``, every Signed Tree Head (signature, chaining and the
Merkle root over the bundled leaves) and the 1:1 mapping of the OCSF events
onto the chain.

Usage::

    uv run python -m scripts.verify_ledger --db aegis_mcp.db \\
        [--pubkey aegis-signing.pub.pem] [--entry-id 42] [--json]
    uv run python -m scripts.verify_ledger --bundle aegis-evidence-bundle.zip \\
        [--pubkey aegis-signing.pub.pem] [--json]

Exit codes: ``0`` valid, ``1`` tampering / verification failure, ``2`` usage
or I/O error (missing database or bundle, unreadable key, not a zip).
"""

import argparse
import json
import sqlite3
import sys
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter, ValidationError

from app.evidence import (
    BUNDLE_FORMAT,
    CHECKPOINTS_FILE,
    DATA_FILES,
    ENTRIES_FILE,
    MANIFEST_FILE,
    OCSF_FILE,
    sha256_file_digest,
)
from app.ledger import GENESIS_HASH, AuditLedger, leaf_bytes, verify_entries
from app.merkle import (
    GENESIS_CHECKPOINT_HASH,
    SignedTreeHead,
    SigningKeyError,
    TreeHead,
    load_public_key,
    merkle_root,
    verify_inclusion,
)
from app.schemas import AuditEntry, SignedCheckpoint

EXIT_VALID = 0
EXIT_TAMPERED = 1
EXIT_ERROR = 2
MAX_BUNDLE_MEMBER_BYTES = 256 * 1024 * 1024
_ENTRIES_ADAPTER = TypeAdapter(list[AuditEntry])


@dataclass
class Report:
    """Verification outcome: failures make the ledger invalid, notes do not."""

    failures: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        """True when no check failed."""
        return not self.failures


def verify_chain(ledger: AuditLedger, report: Report) -> list[bytes]:
    """Verify the hash chain; return the Merkle leaves (entry hashes)."""
    return _report_chain(ledger.list_entries(), report)


def _report_chain(entries: list[AuditEntry], report: Report) -> list[bytes]:
    """Verify ``entries`` as a complete chain; return the Merkle leaves."""
    result = verify_entries(entries)
    if result.valid:
        report.notes.append(
            f"hash chain intact: {result.total_entries} entries "
            f"({result.legacy_entries} legacy v1)"
        )
    else:
        report.failures.append(
            f"hash chain broken at entry id {result.corrupted_entry_id}"
        )
    return [leaf_bytes(entry.entry_hash) for entry in entries]


def _check_checkpoint(
    checkpoint: SignedTreeHead,
    expected_prev: str,
    previous_size: int,
    leaves: Sequence[bytes],
    trusted_key: bytes | None,
) -> list[str]:
    """Failures for one checkpoint (signature, chaining, size, Merkle root)."""
    head = checkpoint.head
    label = f"checkpoint tree_size={head.tree_size}"
    failures: list[str] = []
    if not checkpoint.verify(trusted_key):
        failures.append(f"{label}: invalid Ed25519 signature or untrusted key")
    if head.prev_checkpoint_hash != expected_prev:
        failures.append(f"{label}: broken checkpoint chain (prev_checkpoint_hash)")
    if not previous_size <= head.tree_size <= len(leaves):
        failures.append(f"{label}: tree size outside the ledger (truncation?)")
    elif merkle_root(leaves[: head.tree_size]).hex() != head.root_hash:
        failures.append(f"{label}: Merkle root does not match ledger entries")
    return failures


def verify_checkpoints(
    checkpoints: Sequence[SignedTreeHead],
    leaves: Sequence[bytes],
    trusted_key: bytes | None,
    report: Report,
) -> None:
    """Verify every Signed Tree Head and the checkpoint chain."""
    if not checkpoints:
        if trusted_key is not None:
            report.failures.append("no signed checkpoints, but --pubkey was given")
        else:
            report.notes.append("no signed checkpoints found")
        return
    expected_prev = GENESIS_CHECKPOINT_HASH
    previous_size = 0
    for checkpoint in checkpoints:
        report.failures.extend(
            _check_checkpoint(
                checkpoint, expected_prev, previous_size, leaves, trusted_key
            )
        )
        expected_prev = checkpoint.head.digest()
        previous_size = checkpoint.head.tree_size
    latest = checkpoints[-1]
    report.notes.append(
        f"{len(checkpoints)} signed checkpoints verified "
        f"(key {latest.key_fingerprint}); "
        f"{len(leaves) - latest.head.tree_size} entries after the latest one"
    )
    if trusted_key is None:
        report.notes.append("signing key not pinned: pass --pubkey to pin it")


def verify_entry(
    ledger: AuditLedger, entry_id: int, trusted_key: bytes | None, report: Report
) -> None:
    """Verify the RFC 6962 inclusion proof of one entry."""
    bundle = ledger.inclusion_proof(entry_id)
    if bundle is None:
        report.failures.append(f"entry {entry_id} not found")
        return
    proven = verify_inclusion(
        leaf_bytes(bundle.entry_hash),
        bundle.leaf_index,
        bundle.tree_size,
        [bytes.fromhex(node) for node in bundle.audit_path],
        bytes.fromhex(bundle.root_hash),
    )
    checkpoint = bundle.checkpoint
    if not proven:
        report.failures.append(f"entry {entry_id}: inclusion proof invalid")
    elif checkpoint is None:
        report.notes.append(
            f"entry {entry_id}: included in the current tree but not yet "
            "covered by a signed checkpoint"
        )
    elif checkpoint.head.root_hash != bundle.root_hash or not checkpoint.verify(
        trusted_key
    ):
        report.failures.append(
            f"entry {entry_id}: not committed by a valid signed checkpoint"
        )
    else:
        report.notes.append(
            f"entry {entry_id}: inclusion proven (leaf {bundle.leaf_index} of "
            f"signed tree size {bundle.tree_size})"
        )


def run(db: Path, trusted_key: bytes | None, entry_id: int | None) -> Report:
    """Run every offline check against the ledger at ``db`` (read-only)."""
    ledger = AuditLedger(str(db), wal=False, read_only=True)
    report = Report()
    leaves = verify_chain(ledger, report)
    verify_checkpoints(ledger.list_checkpoints(), leaves, trusted_key, report)
    if entry_id is not None:
        verify_entry(ledger, entry_id, trusted_key, report)
    return report


# --------------------------------------------------------------------------
# Evidence bundle (.zip) verification
# --------------------------------------------------------------------------


class BundleError(ValueError):
    """The file is not a readable evidence bundle (usage / I/O error)."""


def read_bundle(path: Path) -> dict[str, bytes]:
    """Read every archive member, refusing oversized (zip-bomb) members.

    ``zipfile`` never inflates past a member's declared ``file_size`` (and
    checks its CRC), so bounding the declared size bounds memory use.
    """
    try:
        with zipfile.ZipFile(path) as archive:
            members: dict[str, bytes] = {}
            for info in archive.infolist():
                if info.file_size > MAX_BUNDLE_MEMBER_BYTES:
                    raise BundleError(f"bundle member too large: {info.filename}")
                members[info.filename] = archive.read(info)
    except zipfile.BadZipFile as exc:
        raise BundleError(f"not a valid zip archive: {exc}") from exc
    return members


def _parse_json(data: bytes, name: str, report: Report) -> Any:
    """Decode one JSON member; record a failure and return None on error."""
    try:
        return json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        report.failures.append(f"{name}: not valid JSON")
        return None


def _check_digest(
    name: str, members: dict[str, bytes], listed: Any, report: Report
) -> None:
    """Compare one member against its manifest SHA-256 and size."""
    data = members.get(name)
    if data is None:
        report.failures.append(f"{name}: listed in manifest but missing")
    elif not isinstance(listed, dict) or listed.get("sha256") != sha256_file_digest(
        data
    ):
        report.failures.append(f"{name}: SHA-256 digest mismatch")
    elif listed.get("bytes") != len(data):
        report.failures.append(f"{name}: size mismatch")


def verify_manifest(members: dict[str, bytes], report: Report) -> dict[str, Any]:
    """Validate the manifest and every file digest; return the manifest."""
    raw = members.get(MANIFEST_FILE)
    manifest = _parse_json(raw, MANIFEST_FILE, report) if raw is not None else None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        report.failures.append(f"{MANIFEST_FILE}: missing or malformed")
        return {}
    if manifest.get("format") != BUNDLE_FORMAT:
        report.failures.append(f"{MANIFEST_FILE}: unsupported bundle format")
    files: dict[str, Any] = manifest["files"]
    for name in DATA_FILES:
        if name not in files:
            report.failures.append(f"{name}: not pinned by the manifest")
    for name, listed in sorted(files.items()):
        _check_digest(name, members, listed, report)
    for name in sorted(set(members) - set(files) - {MANIFEST_FILE}):
        report.failures.append(f"{name}: unexpected file not pinned by the manifest")
    if not report.failures:
        report.notes.append(f"manifest digests verified ({len(files)} files)")
    return manifest


def load_entries(members: dict[str, bytes], report: Report) -> list[AuditEntry]:
    """Bundled ledger entries (empty, with a failure, when malformed)."""
    raw = _parse_json(members.get(ENTRIES_FILE, b""), ENTRIES_FILE, report)
    try:
        return _ENTRIES_ADAPTER.validate_python(raw)
    except ValidationError:
        report.failures.append(f"{ENTRIES_FILE}: entries fail schema validation")
        return []


def _to_checkpoint(item: Any) -> SignedTreeHead:
    """Rebuild a Signed Tree Head; its stated hash must match the head."""
    model = SignedCheckpoint.model_validate(item)
    head = TreeHead(
        model.tree_size, model.root_hash, model.timestamp, model.prev_checkpoint_hash
    )
    if head.digest() != model.checkpoint_hash:
        raise ValueError(f"checkpoint tree_size={model.tree_size}: hash mismatch")
    return SignedTreeHead(
        head=head, signature=model.signature, public_key=model.public_key
    )


def load_checkpoints(members: dict[str, bytes], report: Report) -> list[SignedTreeHead]:
    """Bundled Signed Tree Heads (empty, with a failure, when malformed)."""
    raw = _parse_json(members.get(CHECKPOINTS_FILE, b""), CHECKPOINTS_FILE, report)
    if not isinstance(raw, list):
        report.failures.append(f"{CHECKPOINTS_FILE}: expected a JSON list")
        return []
    try:
        return [_to_checkpoint(item) for item in raw]
    except ValueError as exc:  # pydantic.ValidationError is a ValueError
        report.failures.append(f"{CHECKPOINTS_FILE}: {str(exc).splitlines()[0]}")
        return []


def _ocsf_mismatch(line: bytes, entry: AuditEntry) -> bool:
    """True when an OCSF event does not describe ``entry``."""
    try:
        event = json.loads(line)
        observed = (
            event["metadata"]["uid"],
            event["metadata"]["sequence"],
            event["unmapped"]["integrity"]["entry_hash"],
        )
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError):
        return True
    return observed != (entry.entry_hash, entry.id, entry.entry_hash)


def verify_ocsf(
    data: bytes,
    entries: list[AuditEntry],
    manifest: dict[str, Any],
    report: Report,
) -> None:
    """OCSF events must map 1:1, in order, onto the (filtered) ledger chain."""
    agent_filter = manifest.get("agent_id_filter")
    expected = [e for e in entries if not agent_filter or e.agent_id == agent_filter]
    lines = data.splitlines()
    if len(lines) != len(expected) or len(lines) != manifest.get("ocsf_event_count"):
        report.failures.append(
            f"{OCSF_FILE}: {len(lines)} events, expected {len(expected)}"
        )
        return
    for line, entry in zip(lines, expected, strict=True):
        if _ocsf_mismatch(line, entry):
            report.failures.append(f"{OCSF_FILE}: event for entry {entry.id} altered")
            return
    report.notes.append(f"{len(lines)} OCSF events match the ledger chain")


def _check_counts(
    manifest: dict[str, Any],
    entries: list[AuditEntry],
    checkpoints: list[SignedTreeHead],
    report: Report,
) -> None:
    """Manifest counts and recorded head hash must match the bundled data."""
    if manifest.get("entry_count") != len(entries):
        report.failures.append("manifest entry_count does not match the ledger")
    if manifest.get("checkpoint_count") != len(checkpoints):
        report.failures.append("manifest checkpoint_count does not match")
    recorded = manifest.get("chain_verification")
    head = entries[-1].entry_hash if entries else GENESIS_HASH
    if isinstance(recorded, dict) and recorded.get("head_hash") not in (head, None):
        report.failures.append("manifest chain head_hash does not match the ledger")


def run_bundle(path: Path, trusted_key: bytes | None) -> Report:
    """Verify an exported evidence bundle completely offline."""
    members = read_bundle(path)
    report = Report()
    manifest = verify_manifest(members, report)
    entries = load_entries(members, report)
    checkpoints = load_checkpoints(members, report)
    leaves = _report_chain(entries, report)
    verify_checkpoints(checkpoints, leaves, trusted_key, report)
    verify_ocsf(members.get(OCSF_FILE, b""), entries, manifest, report)
    _check_counts(manifest, entries, checkpoints, report)
    return report


def build_parser() -> argparse.ArgumentParser:
    """CLI arguments."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--db", type=Path, help="SQLite ledger")
    source.add_argument(
        "--bundle", type=Path, help="Exported evidence bundle (.zip) to verify"
    )
    parser.add_argument(
        "--pubkey",
        type=Path,
        help="Trusted Ed25519 public key (PEM or 64 hex chars) to pin",
    )
    parser.add_argument("--entry-id", type=int, help="Verify one inclusion proof")
    parser.add_argument("--json", action="store_true", help="JSON report")
    return parser


def _emit(report: Report, as_json: bool) -> None:
    """Print the report (human-readable or JSON)."""
    if as_json:
        document = {
            "valid": report.valid,
            "failures": report.failures,
            "notes": report.notes,
        }
        print(json.dumps(document, indent=2))
        return
    for note in report.notes:
        print(f"OK    {note}")
    for failure in report.failures:
        print(f"FAIL  {failure}")
    print("VALID" if report.valid else "TAMPERED")


def _execute(args: argparse.Namespace) -> Report:
    """Dispatch to the database or the evidence-bundle verifier."""
    trusted = load_public_key(args.pubkey.read_bytes()) if args.pubkey else None
    if args.bundle is not None:
        return run_bundle(args.bundle, trusted)
    return run(args.db, trusted, args.entry_id)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint; returns the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.bundle is not None and args.entry_id is not None:
        parser.error("--entry-id requires --db")
    target: Path = args.bundle or args.db
    if not target.is_file():
        kind = "evidence bundle" if args.bundle else "ledger database"
        print(f"error: {kind} not found: {target}", file=sys.stderr)
        return EXIT_ERROR
    try:
        report = _execute(args)
    except (OSError, SigningKeyError, sqlite3.Error, BundleError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _emit(report, args.json)
    return EXIT_VALID if report.valid else EXIT_TAMPERED


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
