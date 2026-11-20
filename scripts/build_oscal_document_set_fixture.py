#!/usr/bin/env python3
"""Build a SYNTHETIC linked OSCAL test set, never an agency authorization package.

Input is the failed-pack produced by build_federalproof_fixture.py. Imports on
copies are changed for this fixture; the original FederalProof pack is untouched.
The minimal SSP/AP exercise schema and link mechanics, not control sufficiency.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from dspy_security_bench.jsonio import decode_json_object, read_regular_bytes
from dspy_security_bench.outputio import check_new_directory, write_new_file

BASE = "https://synthetic.example.test/oscal/"


def fixture_documents(pack: Path) -> dict:
    documents = {role: decode_json_object(read_regular_bytes(pack / name, 10_000_000), 10_000_000)
                 for role, name in (("assessment-results", "assessment-results.json"), ("poam", "poam.json"))}
    documents["assessment-results"]["assessment-results"]["import-ap"]["href"] = "assessment-plan.json"
    documents["poam"]["plan-of-action-and-milestones"]["import-ssp"]["href"] = "/oscal/ssp.json"

    def metadata(title):
        return {"title": "SYNTHETIC fixture: " + title, "last-modified": "2026-11-19T00:00:00Z",
                "version": "fixture-1", "oscal-version": "1.2.2"}

    documents["assessment-plan"] = {"assessment-plan": {
        "uuid": "76d6bd92-c020-4ca5-a18d-ed36b4e505e7", "metadata": metadata("assessment plan"),
        "import-ssp": {"href": "ssp.json"},
        "reviewed-controls": {"control-selections": [{"include-all": {}}]},
    }}
    documents["system-security-plan"] = {"system-security-plan": {
        "uuid": "81cfbf10-e994-4854-a527-7c2a1f25206b", "metadata": metadata("system security plan"),
        "import-profile": {"href": "https://synthetic.example.test/unresolved-profile.json"},
        "system-characteristics": {
            "system-ids": [{"id": "SYNTHETIC-ONLY"}], "system-name": "Offline schema fixture",
            "description": "No real system, agency, operational controls, or authorization.",
            "system-information": {"information-types": [{"title": "Synthetic alerts", "description": "Inert records."}]},
            "status": {"state": "under-development"},
            "authorization-boundary": {"description": "Inert local test data only."},
        },
        "system-implementation": {"components": [{
            "uuid": "019060ed-70c7-466d-8807-debde1fe0ca1", "type": "software", "title": "Synthetic component",
            "description": "Inert fixture, not evaluated software.", "status": {"state": "under-development"},
        }]},
        "control-implementation": {"description": "Placeholder to exercise the schema, not a control assessment.",
                                   "implemented-requirements": [{"uuid": "d652205e-f0ee-4af5-88d2-33aca670a477",
                                                                 "control-id": "synthetic-placeholder"}]},
    }}
    return documents


def _encode(document: dict) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _add_back_matter(documents: dict) -> None:
    # Bind children before parents so an embedded copy contains the final bytes
    # of the target, including its own back-matter imports.
    for source, field, target, name in (
        ("assessment-plan", "import-ssp", "system-security-plan", "ssp.json"),
        ("assessment-results", "import-ap", "assessment-plan", "assessment-plan.json"),
        ("poam", "import-ssp", "system-security-plan", "ssp.json"),
    ):
        root = documents[source][source if source != "poam" else "plan-of-action-and-milestones"]
        identifier = str(uuid5(NAMESPACE_URL, BASE + source + "#synthetic-import"))
        raw = _encode(documents[target])
        resource = {"uuid": identifier, "title": "SYNTHETIC linked JSON fixture", "rlinks": [{
            "href": name, "media-type": "application/oscal+json",
            "hashes": [{"algorithm": "SHA-256", "value": hashlib.sha256(raw).hexdigest()}],
        }]}
        if source != "poam":
            resource["base64"] = {"filename": name, "media-type": "application/oscal+json",
                                  "value": base64.b64encode(raw).decode("ascii")}
        root[field]["href"] = "#" + identifier
        root.setdefault("back-matter", {}).setdefault("resources", []).append(resource)


def build_fixture(pack: Path, output: Path, *, back_matter: bool = False) -> str:
    documents = fixture_documents(pack)
    if back_matter:
        _add_back_matter(documents)
    output = check_new_directory(output)
    output.mkdir(mode=0o700)
    entries = {}
    for role, document in documents.items():
        name = "ssp.json" if role == "system-security-plan" else role + ".json"
        raw = _encode(document)
        write_new_file(output / name, raw)
        entries[role] = {"file": name, "sha256": hashlib.sha256(raw).hexdigest(), "uri": BASE + name}
    manifest = {"document_set_version": 1, "oscal_version": "1.2.2", "documents": entries}
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    write_new_file(output / "manifest.json", raw)
    return hashlib.sha256(raw).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pack", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--back-matter", action="store_true", help="include linked resources and matching embedded JSON copies")
    args = parser.parse_args()
    print(build_fixture(args.pack, args.out, back_matter=args.back_matter))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
