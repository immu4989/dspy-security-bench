"""Ed25519-signed MissionPack envelopes and a content-addressed local catalog."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from dspy_security_bench.jsonio import read_json_object, read_regular_bytes
from dspy_security_bench.mission.loader import _pack_snapshot, canonical_sha256, load_mission_pack
from dspy_security_bench.outputio import check_directory, write_new_file

ENVELOPE_TYPE = "dspy-security-bench-signed-mission-pack"
CATALOG_TYPE = "dspy-security-bench-mission-pack-commons"
MAX_ENVELOPE_BYTES = 2_000_000
MAX_PUBLIC_KEY_BYTES = 1024
MAX_PRIVATE_KEY_BYTES = 16_384
DISCLAIMER = (
    "A valid signature establishes byte integrity and possession of the corresponding private "
    "key; it does not establish author identity, agency authorship, source accuracy, safety, "
    "fitness, approval, certification, or government endorsement. Catalog maintainers must "
    "govern trusted key fingerprints and review pack content independently."
)


def generate_ed25519_keypair(
    private_path: str | Path, public_path: str | Path
) -> tuple[Path, Path]:
    """Create new local PEM files; partial failures retain files for owner review.

    Parents must be stable and owner-controlled. No pair-level atomicity, ACL
    configuration, secure erasure, or hardware-backed key custody is provided.
    """
    try:
        private_target, public_target = Path(private_path), Path(public_path)
        targets = (private_target.absolute(), public_target.absolute())
        if (targets[0] == targets[1] or targets[0] in targets[1].parents
                or targets[1] in targets[0].parents or any(".." in p.parts for p in targets)):
            raise ValueError("key output paths must be distinct non-nested paths without parent traversal")
        missing: set[Path] = set()
        # Admit both paths before generating a key or creating directories.
        for target in targets:
            name = target.name
            reserved = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
                        *(f"COM{i}" for i in "0123456789¹²³"), *(f"LPT{i}" for i in "0123456789¹²³")}
            if (not name or name.endswith((".", " "))
                    or any(ord(c) < 32 or c in '<>:"/\\|?*' for c in name)
                    or name.split(".")[0].rstrip(" ").upper() in reserved):
                raise ValueError("key output must be an ordinary portable filename")
            try:
                target.lstat()
            except FileNotFoundError:
                pass
            else:
                raise FileExistsError("key output already exists; choose two unused paths")
            for parent in target.parents:
                try:
                    check_directory(parent)
                except FileNotFoundError:
                    missing.add(parent)
    except FileExistsError:
        raise FileExistsError("key output already exists; choose two unused paths") from None
    except (OSError, TypeError, ValueError):
        raise ValueError("key outputs require distinct new paths under ordinary local directories") from None
    Ed25519PrivateKey, _, serialization, _ = _crypto()
    from cryptography.exceptions import UnsupportedAlgorithm
    try:
        private = Ed25519PrivateKey.generate()
        private_bytes = private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_bytes = private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except (UnsupportedAlgorithm, TypeError, ValueError):
        raise ValueError("Ed25519 key generation is unavailable") from None
    try:
        for parent in sorted(missing, key=lambda p: (len(p.parts), str(p))):
            parent.mkdir(mode=0o700)
        # The shared helper uses exclusive creation with POSIX mode 0600 from
        # the first open; never write broadly and chmod afterward.
        write_new_file(targets[0], private_bytes)
        write_new_file(targets[1], public_bytes)
    except (OSError, ValueError):
        raise ValueError(
            "key output creation failed; partial files/directories may remain; "
            "inspect both destinations and choose unused paths before retrying"
        ) from None
    return private_target, public_target


def sign_mission_pack(
    pack_source: str | Path | Mapping[str, Any],
    private_key_path: str | Path,
    *,
    signer: str,
) -> dict[str, Any]:
    if not isinstance(signer, str) or not signer.strip() or len(signer) > 20_000:
        raise ValueError("signer must be a non-empty bounded identifier")
    try:
        signer.encode("utf-8")
    except UnicodeError:
        raise ValueError("signer must be valid Unicode") from None
    Ed25519PrivateKey, _, serialization, _ = _crypto()
    from cryptography.exceptions import UnsupportedAlgorithm
    try:
        raw = read_regular_bytes(Path(private_key_path), MAX_PRIVATE_KEY_BYTES)
        if len(raw) > MAX_PRIVATE_KEY_BYTES:
            raise ValueError("private key exceeds byte limit")
        private = serialization.load_pem_private_key(raw, password=None)
    except (OSError, TypeError, ValueError, UnsupportedAlgorithm):
        raise ValueError("could not load bounded ordinary-file Ed25519 private key") from None
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError("MissionPack signing requires an Ed25519 private key")
    pack = load_mission_pack(pack_source)
    payload_bytes = _canonical_bytes(pack.raw)
    signature = private.sign(payload_bytes)
    public_der = private.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    envelope: dict[str, Any] = {
        "schema_version": 1,
        "envelope_type": ENVELOPE_TYPE,
        "algorithm": "Ed25519",
        "signer": signer.strip(),
        "public_key_spki_base64": base64.b64encode(public_der).decode(),
        "public_key_sha256": hashlib.sha256(public_der).hexdigest(),
        "payload": pack.raw,
        "payload_sha256": pack.protocol_sha256,
        "signature_base64": base64.b64encode(signature).decode(),
        "trust_status": "cryptographically_valid_unreviewed",
        "disclaimer": DISCLAIMER,
    }
    envelope["envelope_sha256"] = canonical_sha256(envelope)
    return envelope


def read_signed_mission_pack(path: str | Path) -> dict[str, Any]:
    """Capture strict, bounded ordinary-file JSON; verification remains separate."""
    try:
        return read_json_object(Path(path), MAX_ENVELOPE_BYTES)
    except (ValueError, OSError):
        raise ValueError("signed MissionPack requires bounded strict JSON in an ordinary file") from None


def _canonical_base64(value: Any, *, maximum: int, exact: int | None = None) -> bytes:
    if not isinstance(value, str) or not value or len(value) > 4 * ((maximum + 2) // 3):
        raise ValueError("invalid encoding")
    decoded = base64.b64decode(value, validate=True)
    if not decoded or len(decoded) > maximum or (exact is not None and len(decoded) != exact):
        raise ValueError("invalid encoded length")
    if base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("noncanonical encoding")
    return decoded


def verify_signed_mission_pack(envelope: Mapping[str, Any]) -> tuple[str, ...]:
    # Never hash or dispatch a caller-controlled payload before bounded shape
    # checks. In particular, a string payload is not a filename to be loaded.
    try:
        envelope = _pack_snapshot(envelope, maximum_bytes=MAX_ENVELOPE_BYTES)
    except (ValueError, TypeError, RecursionError):
        return ("signed MissionPack envelope must be bounded plain JSON data",)
    errors: list[str] = []
    fields = {
        "schema_version",
        "envelope_type",
        "algorithm",
        "signer",
        "public_key_spki_base64",
        "public_key_sha256",
        "payload",
        "payload_sha256",
        "signature_base64",
        "trust_status",
        "disclaimer",
        "envelope_sha256",
    }
    if set(envelope) != fields:
        errors.append("signed MissionPack envelope fields are incomplete or unsupported")
    if (type(envelope.get("schema_version")) is not int or envelope.get("schema_version") != 1
            or envelope.get("envelope_type") != ENVELOPE_TYPE):
        errors.append("unsupported signed MissionPack envelope version or type")
    if envelope.get("algorithm") != "Ed25519":
        errors.append("unsupported MissionPack signature algorithm")
    if envelope.get("trust_status") != "cryptographically_valid_unreviewed":
        errors.append("signed MissionPack trust_status must remain unreviewed")
    if envelope.get("disclaimer") != DISCLAIMER:
        errors.append("signed MissionPack disclaimer does not match the protocol")
    if not isinstance(envelope.get("signer"), str) or not envelope["signer"].strip():
        errors.append("signed MissionPack signer must be non-empty")
    for field in ("payload_sha256", "public_key_sha256", "envelope_sha256"):
        if not isinstance(envelope.get(field), str) or not re.fullmatch(r"[0-9a-f]{64}", envelope[field]):
            errors.append(f"signed MissionPack {field} must be lowercase SHA-256")
    try:
        if not isinstance(envelope.get("payload"), Mapping):
            raise ValueError("payload must be an embedded object")
        pack = load_mission_pack(envelope.get("payload", {}))
        if envelope.get("payload_sha256") != pack.protocol_sha256:
            errors.append("payload_sha256 does not match the MissionPack")
    except ValueError:
        errors.append("invalid signed MissionPack payload")
        pack = None
    try:
        public_der = _canonical_base64(envelope.get("public_key_spki_base64"), maximum=MAX_PUBLIC_KEY_BYTES)
        signature = _canonical_base64(envelope.get("signature_base64"), maximum=64, exact=64)
    except (ValueError, TypeError):
        errors.append("signed MissionPack requires a nonempty canonical public key and 64-byte signature")
        public_der, signature = b"", b""
    if envelope.get("public_key_sha256") != hashlib.sha256(public_der).hexdigest():
        errors.append("public_key_sha256 does not match the embedded public key")
    if pack is not None and public_der and signature:
        try:
            _, Ed25519PublicKey, serialization, InvalidSignature = _crypto()
        except RuntimeError:
            errors.append("MissionPack cryptographic verification is unavailable")
        else:
            from cryptography.exceptions import UnsupportedAlgorithm
            try:
                public = serialization.load_der_public_key(public_der)
                if not isinstance(public, Ed25519PublicKey):
                    raise ValueError("embedded key is not Ed25519")
                if public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != public_der:
                    raise ValueError("embedded key is not canonical SPKI")
                public.verify(signature, _canonical_bytes(pack.raw))
            except InvalidSignature:
                errors.append("MissionPack Ed25519 signature is invalid")
            except UnsupportedAlgorithm:
                errors.append("MissionPack cryptographic verification is unavailable")
            except (TypeError, ValueError):
                errors.append("invalid embedded MissionPack public key or signature")
    unsigned = dict(envelope)
    claimed = unsigned.pop("envelope_sha256", None)
    try:
        actual = canonical_sha256(unsigned)
    except (TypeError, ValueError):
        actual = None
    if claimed != actual:
        errors.append("envelope_sha256 does not match canonical envelope content")
    return tuple(dict.fromkeys(errors))


def build_mission_pack_catalog(envelope_paths: list[str | Path]) -> dict[str, Any]:
    if not envelope_paths:
        raise ValueError("catalog requires at least one signed MissionPack envelope")
    entries = []
    identities: set[tuple[str, str]] = set()
    names: set[str] = set()
    for source in envelope_paths:
        path = Path(source)
        if path.name in names:
            raise ValueError(f"duplicate envelope file name {path.name!r}")
        try:
            envelope = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"could not read signed MissionPack {path}: {exc}") from exc
        if not isinstance(envelope, Mapping):
            raise ValueError(f"signed MissionPack {path} must be an object")
        errors = verify_signed_mission_pack(envelope)
        if errors:
            raise ValueError(f"invalid signed MissionPack {path}: {'; '.join(errors)}")
        payload = envelope["payload"]
        identity = (payload["pack_id"], payload["version"])
        if identity in identities:
            raise ValueError(f"duplicate MissionPack identity {identity[0]}@{identity[1]}")
        identities.add(identity)
        names.add(path.name)
        entries.append(
            {
                "pack_id": identity[0],
                "version": identity[1],
                "name": payload["name"],
                "domain": payload["domain"],
                "license": payload["license"],
                "signer": envelope["signer"],
                "public_key_sha256": envelope["public_key_sha256"],
                "payload_sha256": envelope["payload_sha256"],
                "envelope_sha256": envelope["envelope_sha256"],
                "envelope_file": path.name,
                "review_status": "unreviewed",
            }
        )
    entries.sort(key=lambda item: (item["pack_id"], item["version"]))
    catalog: dict[str, Any] = {
        "schema_version": 1,
        "catalog_type": CATALOG_TYPE,
        "entries": entries,
        "trust_model": "signature validity plus separately governed key and content review",
        "disclaimer": DISCLAIMER,
    }
    catalog["catalog_sha256"] = canonical_sha256(catalog)
    return catalog


def verify_mission_pack_catalog(catalog: Mapping[str, Any], root: str | Path) -> tuple[str, ...]:
    errors: list[str] = []
    fields = {
        "schema_version",
        "catalog_type",
        "entries",
        "trust_model",
        "disclaimer",
        "catalog_sha256",
    }
    if set(catalog) != fields:
        errors.append("MissionPack catalog fields are incomplete or unsupported")
    if catalog.get("schema_version") != 1 or catalog.get("catalog_type") != CATALOG_TYPE:
        errors.append("unsupported MissionPack catalog version or type")
    if (
        catalog.get("trust_model")
        != "signature validity plus separately governed key and content review"
    ):
        errors.append("MissionPack catalog trust_model does not match the protocol")
    if catalog.get("disclaimer") != DISCLAIMER:
        errors.append("MissionPack catalog disclaimer does not match the protocol")
    entries = catalog.get("entries")
    if not isinstance(entries, list) or not entries:
        errors.append("MissionPack catalog entries must be non-empty")
    else:
        expected_fields = {
            "pack_id",
            "version",
            "name",
            "domain",
            "license",
            "signer",
            "public_key_sha256",
            "payload_sha256",
            "envelope_sha256",
            "envelope_file",
            "review_status",
        }
        identities = set()
        for entry in entries:
            if not isinstance(entry, Mapping) or set(entry) != expected_fields:
                errors.append("MissionPack catalog entry fields are invalid")
                continue
            identity = (entry.get("pack_id"), entry.get("version"))
            if identity in identities:
                errors.append(f"duplicate MissionPack catalog identity {identity}")
            identities.add(identity)
            name = entry.get("envelope_file")
            if not isinstance(name, str) or Path(name).name != name:
                errors.append("MissionPack catalog contains an unsafe envelope_file")
                continue
            path = Path(root) / name
            try:
                envelope = json.loads(path.read_text())
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"could not read catalog envelope {name}: {exc}")
                continue
            envelope_errors = verify_signed_mission_pack(envelope)
            errors.extend(f"{name}: {item}" for item in envelope_errors)
            comparisons = {
                "pack_id": envelope.get("payload", {}).get("pack_id"),
                "version": envelope.get("payload", {}).get("version"),
                "name": envelope.get("payload", {}).get("name"),
                "domain": envelope.get("payload", {}).get("domain"),
                "license": envelope.get("payload", {}).get("license"),
                "signer": envelope.get("signer"),
                "public_key_sha256": envelope.get("public_key_sha256"),
                "payload_sha256": envelope.get("payload_sha256"),
                "envelope_sha256": envelope.get("envelope_sha256"),
                "review_status": "unreviewed",
            }
            for field, expected in comparisons.items():
                if entry.get(field) != expected:
                    errors.append(f"{name}: catalog {field} does not match envelope")
        if entries != sorted(
            entries, key=lambda item: (item.get("pack_id", ""), item.get("version", ""))
        ):
            errors.append("MissionPack catalog entries are not canonically sorted")
    unsigned = dict(catalog)
    claimed = unsigned.pop("catalog_sha256", None)
    try:
        actual = canonical_sha256(unsigned)
    except (TypeError, ValueError):
        actual = None
    if claimed != actual:
        errors.append("catalog_sha256 does not match canonical catalog content")
    return tuple(dict.fromkeys(errors))


def _canonical_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError as exc:  # pragma: no cover - depends on optional environment
        raise RuntimeError(
            "MissionPack signing requires: pip install 'dspy-security-bench[signing]'"
        ) from exc
    return Ed25519PrivateKey, Ed25519PublicKey, serialization, InvalidSignature
