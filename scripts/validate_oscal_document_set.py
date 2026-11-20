#!/usr/bin/env python3
"""Offline, independently pinned OSCAL import binding review (not authorization).

Source-checkout tooling; requires the locked Node engine in oscal-validator.
Direct/relative HTTPS imports and source-local back-matter resources with
unambiguous JSON links are supported. Unsupported forms never silently pass.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import tempfile
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from dspy_security_bench.jsonio import decode_json_object, read_regular_bytes
from dspy_security_bench.outputio import check_directory, write_new_file
from dspy_security_bench.processio import BoundedProcessError

try:  # Both direct script execution and import by source-checkout tests.
    from .validate_federalproof_oscal import MAX_DOCUMENT_BYTES, validate_document
except ImportError:
    from validate_federalproof_oscal import MAX_DOCUMENT_BYTES, validate_document

MAX_MANIFEST_BYTES = 32_000
BINDING_PROFILE = "https-local-back-matter-v1"
JSON_MEDIA_TYPES = {"application/json", "application/oscal+json"}
HASH_ALGORITHMS = {"SHA-224": "sha224", "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512",
                   "SHA3-224": "sha3_224", "SHA3-256": "sha3_256", "SHA3-384": "sha3_384", "SHA3-512": "sha3_512"}
ROLES = ("assessment-results", "assessment-plan", "system-security-plan", "poam")
ROOT_KEYS = {role: role if role != "poam" else "plan-of-action-and-milestones" for role in ROLES}
SCHEMA_FILES = dict(zip(ROLES, (
    "oscal_assessment-results_schema.json", "oscal_assessment-plan_schema.json",
    "oscal_ssp_schema.json", "oscal_poam_schema.json",
), strict=True))
UNCHECKED = [
    "supplier-identity-and-uri-ownership", "findings-truth-and-freshness",
    "native-evidence-integrity-and-objective-outcomes",
    "ssp-imported-profile-and-catalog", "control-and-objective-reference-resolution",
    "full-metaschema-and-uuid-lifecycle-constraints", "agency-and-fedramp-authorization",
    "unreferenced-attachments-and-alternative-formats", "imported-back-matter-resource-scope",
]


def _digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _https_uri(value: object) -> bool:
    # Deliberately conservative local profile, not a general RFC URI parser.
    # No percent normalization, credentials, query, fragment, or URI guessing.
    if (not isinstance(value, str) or not 1 <= len(value) <= 2048
            or not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9/_~.-]*", value)):
        return False
    try:
        parsed = urlsplit(value)
        return bool(parsed.hostname) and (parsed.port is None or 1 <= parsed.port <= 65535)
    except ValueError:
        return False


def _resolve_import(href: object, base: str) -> str | None:
    if not isinstance(href, str) or not 1 <= len(href) <= 2048:
        return None
    if _https_uri(href):
        return href
    # Restrict to ordinary relative path references. Back-matter fragments,
    # URNs, file URLs, authority-relative URLs, and encoded paths need a separate
    # reviewed resolver; they must not be treated as unchecked success here.
    if (href.startswith("//") or not re.fullmatch(r"[A-Za-z0-9/_~.-]+", href)):
        return None
    resolved = urljoin(base, href)
    return resolved if _https_uri(resolved) else None


def _json_representation(item: dict) -> bool:
    # Media type names are case-insensitive. Parameters do not change the base
    # serialization; equality with the strict UTF-8 JSON target establishes bytes.
    return "media-type" not in item or item["media-type"].split(";", 1)[0].strip().lower() in JSON_MEDIA_TYPES


def _check_import(href: object, base: str, source: dict, target_uri: str, target_raw: bytes) -> dict:
    """Check one import after schema validation; never retrieve or write attachments.

    Media types select representations, not trust. JSON content identity comes from
    the previously pinned and schema-validated target bytes. A link is required even
    when embedded JSON is present so its base URI is not guessed from a filename.
    """
    if not isinstance(href, str) or not href.startswith("#"):
        resolved = _resolve_import(href, base)
        return {"method": "direct-https", "status": "unsupported" if resolved is None else (
            "pass" if resolved == target_uri else "fail")}

    result = {"method": "local-back-matter", "status": "unsupported",
              "representations_checked": 0, "representations_not_checked": 0}

    def stopped(status: str, reason: str) -> dict:
        return {**result, "status": status, "reason": reason}

    if not re.fullmatch(r"#[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", href):
        return stopped("unsupported", "fragment-form")
    resources = [resource for resource in source.get("back-matter", {}).get("resources", [])
                 if resource["uuid"].lower() == href[1:].lower()]
    if not resources:
        return stopped("unsupported", "resource-not-local")
    if len(resources) != 1:
        return stopped("fail", "ambiguous-resource-uuid")
    resource = resources[0]
    links = [link for link in resource.get("rlinks", []) if _json_representation(link)]
    result["representations_not_checked"] = len(resource.get("rlinks", [])) - len(links)
    embedded = resource.get("base64")
    if embedded is not None and not _json_representation(embedded):
        result["representations_not_checked"] += 1
        embedded = None
    if not links:
        return stopped("unsupported", "json-resource-link-required")
    resolved = [_resolve_import(link["href"], base) for link in links]
    if None in resolved:
        return stopped("unsupported", "resource-link-form")
    if target_uri not in resolved:
        return stopped("fail", "resource-uri-mismatch")
    if any(uri != target_uri for uri in resolved):
        return stopped("unsupported", "ambiguous-resource-locations")
    # At most eight hashes of the bounded target, regardless of how many links
    # repeat hash declarations. Do not permit attacker-controlled algorithm names.
    digests = {}
    for link in links:
        seen = set()
        for declared in link.get("hashes", []):
            algorithm = declared["algorithm"]
            if algorithm not in HASH_ALGORITHMS:
                return stopped("unsupported", "hash-algorithm")
            if algorithm in seen:
                return stopped("fail", "duplicate-resource-hash-algorithm")
            seen.add(algorithm)
            if algorithm not in digests:
                digests[algorithm] = hashlib.new(HASH_ALGORITHMS[algorithm], target_raw).hexdigest()
            if declared["value"].lower() != digests[algorithm]:
                return stopped("fail", "resource-hash-mismatch")
        result["representations_checked"] += 1
    if embedded is not None:
        value = embedded["value"]
        if len(value) > ((MAX_DOCUMENT_BYTES + 2) // 3) * 4:
            return stopped("unsupported", "embedded-byte-limit")
        try:
            decoded = base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error):
            return stopped("fail", "embedded-base64-invalid")
        if len(decoded) > MAX_DOCUMENT_BYTES:
            return stopped("unsupported", "embedded-byte-limit")
        # Reject noncanonical padding bits/encodings as well as invalid alphabet
        # and padding. The schema's contentEncoding annotation alone does neither.
        if base64.b64encode(decoded).decode("ascii") != value:
            return stopped("fail", "embedded-base64-noncanonical")
        if decoded != target_raw:
            return stopped("fail", "embedded-content-mismatch")
        result["representations_checked"] += 1
    return {**result, "status": "pass"}


def _capture(manifest_path: Path, expected: str) -> tuple[str, dict, dict]:
    if not _digest(expected):
        raise ValueError("invalid expected digest")
    manifest_path = manifest_path.absolute()
    # Reject observed directory links/reparse points before any untrusted file
    # reads. Deployment owns stable ancestors; this is not race-proof confinement.
    for parent in manifest_path.parents:
        check_directory(parent)
    raw = read_regular_bytes(manifest_path, MAX_MANIFEST_BYTES)
    actual = hashlib.sha256(raw).hexdigest()
    if len(raw) > MAX_MANIFEST_BYTES or actual != expected:
        raise ValueError("manifest digest mismatch or oversized manifest")
    manifest = decode_json_object(raw, MAX_MANIFEST_BYTES)
    if (set(manifest) != {"document_set_version", "oscal_version", "documents"}
            or type(manifest["document_set_version"]) is not int
            or manifest["document_set_version"] != 1 or manifest["oscal_version"] != "1.2.2"
            or not isinstance(manifest["documents"], dict)
            or set(manifest["documents"]) not in (set(ROLES[:3]), set(ROLES))):
        raise ValueError("unsupported manifest shape")
    entries = manifest["documents"]
    names, uris = set(), set()
    for entry in entries.values():
        if (not isinstance(entry, dict) or set(entry) != {"file", "sha256", "uri"}
                or not isinstance(entry["file"], str)
                or not re.fullmatch(r"[a-z][a-z0-9_-]{0,62}\.json", entry["file"])
                or entry["file"][:-5] in {"con", "prn", "aux", "nul", *(
                    f"{prefix}{n}" for prefix in ("com", "lpt") for n in range(1, 10))}
                or not _digest(entry["sha256"]) or not _https_uri(entry["uri"])
                or entry["file"] in names or entry["uri"] in uris
                or entry["file"].casefold() == manifest_path.name.casefold()):
            raise ValueError("unsupported or ambiguous document binding")
        names.add(entry["file"])
        uris.add(entry["uri"])
    # At most four 10 MB inputs; all roles and names are checked before opening
    # any document. Reuse these exact captured bytes for both kinds of checks.
    captured = {}
    for role in ROLES:
        if role not in entries:
            continue
        entry = entries[role]
        raw = read_regular_bytes(manifest_path.parent / entry["file"], MAX_DOCUMENT_BYTES)
        if len(raw) > MAX_DOCUMENT_BYTES or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            raise ValueError("document digest mismatch or oversized document")
        captured[role] = (raw, decode_json_object(raw, MAX_DOCUMENT_BYTES))
    return actual, entries, captured


def _empty_report() -> dict:
    return {
        "review_version": 1, "review_type": "oscal-offline-import-bindings",
        "binding_profile": BINDING_PROFILE,
        "oscal_version": "1.2.2", "manifest_sha256": None,
        "gate_passed": False, "exit_code": 2, "checks": [],
        "not_checked": list(UNCHECKED),
        "notice": "Unsigned local technical review; not certification or authorization.",
    }


def review_document_set(manifest_path: Path, expected: str, schema_dir: Path) -> dict:
    """Return a content-omitting report; failed or unavailable checks never pass."""
    report = _empty_report()
    checks = report["checks"]
    try:
        actual, entries, captured = _capture(Path(manifest_path), expected)
    except (ValueError, OSError):
        checks.append({"id": "pinned-inputs", "status": "unavailable"})
        return report
    report["manifest_sha256"] = actual
    checks.append({"id": "pinned-inputs", "status": "pass"})
    with tempfile.TemporaryDirectory(prefix="dsb-oscal-set-") as temporary:
        for role, (raw, _) in captured.items():
            try:
                copy = Path(temporary) / (role + ".json")
                write_new_file(copy, raw)
                result = validate_document(copy, Path(schema_dir) / SCHEMA_FILES[role], role)
                status = "pass" if result["valid"] else "fail"
            except (ValueError, OSError, BoundedProcessError):
                status = "unavailable"
            check = {"id": "schema:" + role, "status": status}
            if status == "fail":
                # These identify the assertion in the trusted pinned schema,
                # never a path or dynamic field name in the supplied document.
                check["assertion"] = {key: result.get(key) for key in ("keyword", "schema_path")}
            checks.append(check)
    if any(check["status"] != "pass" for check in checks):
        checks.append({"id": "import-bindings", "status": "not_evaluated"})
    else:
        roots = {role: document[ROOT_KEYS[role]] for role, (_, document) in captured.items()}
        # These reads are safe only after every role has passed its pinned schema.
        checks.append({"id": "model-versions", "status": "pass" if all(
            root["metadata"]["oscal-version"] == "1.2.2" for root in roots.values()) else "fail"})
        uuids = [root["uuid"].lower() for root in roots.values()]
        checks.append({"id": "distinct-document-uuids", "status": "pass" if len(set(uuids)) == len(uuids) else "fail"})
        links = [("assessment-results", "import-ap", "assessment-plan"),
                 ("assessment-plan", "import-ssp", "system-security-plan")]
        if "poam" in roots:
            links.append(("poam", "import-ssp", "system-security-plan"))
        for source, field, target in links:
            href = roots[source].get(field, {}).get("href")
            result = _check_import(href, entries[source]["uri"], roots[source], entries[target]["uri"], captured[target][0])
            checks.append({"id": source + ":" + field, **result})
    statuses = {check["status"] for check in checks}
    report["exit_code"] = 2 if statuses & {"unavailable", "unsupported"} else (1 if "fail" in statuses else 0)
    report["gate_passed"] = report["exit_code"] == 0
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--expected-manifest-sha256", required=True)
    parser.add_argument("--schema-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        report = review_document_set(args.manifest, args.expected_manifest_sha256, args.schema_dir)
    except (OSError, ValueError, BoundedProcessError):
        # Includes private-workspace setup/cleanup failure. Never print path or
        # document-derived exceptions, or a passing report before cleanup ends.
        report = _empty_report()
        report["checks"].append({"id": "review-execution", "status": "unavailable"})
    print(json.dumps(report, sort_keys=True))
    return report["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
