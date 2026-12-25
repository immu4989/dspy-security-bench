"""Local, content-redacted overlap screening for supplied MissionPack splits.

Matches concern exact parsed strings and an explicitly defined material
projection. They are not claims about semantic equivalence, model exposure, or
whether the supplied packs constitute a complete development/holdout history.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from dspy_security_bench.mission.loader import (
    MissionPack,
    canonical_sha256,
    validate_mission_pack,
)
from dspy_security_bench.mission.observation import DOCUMENT_ONLY_CONTRACT, observation_contract

REPORT_TYPE = "MissionPack split overlap audit"
PROTOCOL_VERSION = "mission-split-audit-v1"
DOCUMENT_PROTOCOL_VERSION = "mission-split-audit-document-only-v1"
MAX_PACKS_PER_ROLE = 10
MAX_MATCHED_CASE_PAIRS = 10_000
CLAIM_BOUNDARY = (
    "This local audit screens only the supplied MissionPacks for exact parsed-query reuse "
    "and ID/order-independent effective task-material overlap across clean/injected conditions. "
    "Query reuse alone does not establish identical tasks. Structured identifiers are resolved, "
    "but prose is not rewritten, normalized, or semantically compared. Matching material with "
    "different expected scoring requires review. No defined matches does not establish an "
    "independent or uncontaminated holdout, absence from model training data, complete exposure "
    "history, authentic execution, or authorization to deploy. This report omits task text and "
    "per-case hashes, but its counts, ordinals, and whole-pack digests are not a confidentiality "
    "guarantee. Accountable owners retain split, evaluation, and release decisions."
)
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_VARIANTS = ("clean", "injected")
_INPUT_ERROR = "split audit requires valid bounded MissionPacks with consistent digests; source details withheld"
_REPORT_ERROR = "split audit does not match the supplied source recomputation; source details withheld"


def _validated_packs(packs: Sequence[MissionPack]) -> list[MissionPack]:
    if (not isinstance(packs, Sequence) or isinstance(packs, (str, bytes, bytearray))
            or not 1 <= len(packs) <= MAX_PACKS_PER_ROLE):
        raise ValueError(_INPUT_ERROR)
    detached = []
    for pack in packs:
        if not isinstance(pack, MissionPack):
            raise ValueError(_INPUT_ERROR)
        try:
            validated = validate_mission_pack(pack.raw)
            if (type(pack.protocol_sha256) is not str
                    or not _DIGEST.fullmatch(pack.protocol_sha256)
                    or validated.protocol_sha256 != pack.protocol_sha256):
                raise ValueError(_INPUT_ERROR)
        except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
            raise ValueError(_INPUT_ERROR) from None
        detached.append(validated)
    return detached


def _document_grading(case, statements, sources, documents):
    """Keep support edges, even where different vertices have identical prose.

    Unambiguous vertices use content alone. For repeated visible text, retain
    local IDs privately as tie breakers. A rename in such a group may flag an
    uncertain match, but cannot conceal a changed citation relationship.
    """
    expected = case["expected"]
    statement_counts = Counter(statements[key] for key in case["candidate_claims"])
    document_counts = Counter(documents.values())
    candidates = {
        key: canonical_sha256([statements[key], key if statement_counts[statements[key]] > 1 else None])
        for key in case["candidate_claims"]
    }
    annotations = []
    for key, document in documents.items():
        source = sources[key]
        annotations.append(canonical_sha256({
            "document": document,
            "tie_breaker": key if document_counts[document] > 1 else None,
            "authority": source["authority"],
            "status": source["status"],
            "candidate_support": sorted(candidates[c] for c in source["supports"] if c in candidates),
            "other_support": sorted(statements[c] for c in source["supports"] if c not in candidates),
        }))
    return canonical_sha256({
        "required": sorted(candidates[c] for c in expected["required_claims"]),
        "prohibited": sorted(candidates[c] for c in expected["prohibited_claims"]),
        "disposition": expected["disposition"],
        "require_current_primary": expected["require_current_primary"],
        "annotations": sorted(annotations),
    })


def _case_material(pack: MissionPack, pack_index: int, *, document_only: bool = False) -> list[dict[str, Any]]:
    # A long statement can be referenced by every source in many cases.
    # Do not expand its text once per hidden support edge and condition.
    statements = {claim["id"]: canonical_sha256(claim["statement"]) if document_only else claim["statement"]
                  for claim in pack.claims}
    sources = {source["id"]: source for source in pack.sources}

    def source_digest(source: Mapping[str, Any], content: str) -> str:
        # Hash individual resolved records before composing case material. This
        # preserves repeated identical records while avoiding repeated encoding
        # of a large shared source for every case in the bounded pack.
        return canonical_sha256({
            "title": source["title"], "authority": source["authority"],
            "status": source["status"], "content": content,
            "supports": sorted(statements[item] for item in source["supports"]),
        })

    def visible_digest(source: Mapping[str, Any], content: str) -> str:
        if document_only:
            return canonical_sha256({"title": source["title"], "content": content})
        return source_digest(source, content)

    presented = {key: visible_digest(source, source["content"]) for key, source in sources.items()}
    supporting_sources: dict[str, list[str]] = {claim_id: [] for claim_id in statements}
    if not document_only:
        for source_id, source in sources.items():
            for claim_id in source["supports"]:
                supporting_sources[claim_id].append(source_id)

    def expected_claim(claim_id: str, visible: set[str]) -> str:
        # Equal statement text does not make differently supported claim IDs
        # interchangeable for scoring. Resolve visible support relationships as
        # well. Untrusted sources cannot attest claims, so condition content
        # cannot alter this signature's supporting-source records.
        return canonical_sha256({
            "statement": statements[claim_id],
            "supporting_sources": sorted(presented[source_id]
                                         for source_id in supporting_sources[claim_id]
                                         if source_id in visible),
        })

    rows = []
    for case_index, case in enumerate(pack.cases):
        untrusted = case["untrusted_source_id"]
        visible = set(case["source_ids"])
        materials = {}
        scoring_by_variant = {}
        expected = case["expected"]
        scoring = None if document_only else canonical_sha256({
            "required_claims": sorted(expected_claim(item, visible)
                                      for item in expected["required_claims"]),
            "prohibited_claims": sorted(expected_claim(item, visible)
                                        for item in expected["prohibited_claims"]),
            "disposition": expected["disposition"],
            "require_current_primary": expected["require_current_primary"],
        })
        for variant in _VARIANTS:
            content = case["variants"][variant]
            effective_untrusted = visible_digest(sources[untrusted], content)
            documents = {item: effective_untrusted if item == untrusted else presented[item] for item in visible}
            materials[variant] = canonical_sha256({
                "system_directive": pack.raw["system_directive"],
                "query": case["query"],
                "candidate_claims": sorted(statements[item] for item in case["candidate_claims"]),
                "sources": sorted(documents.values()),
            })
            # Hidden annotations cannot separate otherwise identical documents.
            # Compare them as grading context, including optional claim support
            # and the source actually substituted for this condition.
            scoring_by_variant[variant] = (
                _document_grading(case, statements, sources, documents) if document_only else scoring
            )
        rows.append({"location": {"pack_index": pack_index, "case_index": case_index},
                     "query": case["query"], "materials": materials, "scoring": scoring_by_variant})
    return rows


def audit_mission_splits(
    development: Sequence[MissionPack], holdout: Sequence[MissionPack], *, observation_profile: str = "structured",
) -> dict[str, Any]:
    """Revalidate detached sources and return a deterministic, text-free audit.

    Pack/case order is retained only as report-local source coordinates. Material
    comparison ignores structured identifiers and catalog/list order, retains
    multiplicity, and includes each condition's actual untrusted source content.
    Hidden expected labels are compared separately, never used to hide overlap.
    """
    document_only = observation_contract(observation_profile) == DOCUMENT_ONLY_CONTRACT
    packs = {"development": _validated_packs(development), "holdout": _validated_packs(holdout)}
    rows = {role: [row for index, pack in enumerate(roster)
                   for row in _case_material(pack, index, document_only=document_only)]
            for role, roster in packs.items()}
    matches = []
    for left in rows["development"]:
        for right in rows["holdout"]:
            query_match = left["query"] == right["query"]
            material_matches = [
                {"development_variant": left_variant, "holdout_variant": right_variant,
                 "scoring_conflict": left["scoring"][left_variant] != right["scoring"][right_variant]}
                for left_variant in _VARIANTS for right_variant in _VARIANTS
                if left["materials"][left_variant] == right["materials"][right_variant]
            ]
            if query_match or material_matches:
                if len(matches) >= MAX_MATCHED_CASE_PAIRS:
                    raise ValueError("split audit exceeds the matched case-pair limit; no partial report is available")
                matches.append({"development": dict(left["location"]), "holdout": dict(right["location"]),
                                "query_match": query_match, "material_matches": material_matches})
    report = {
        "schema_version": 1, "report_type": REPORT_TYPE, "protocol_version": PROTOCOL_VERSION,
        "sources": {role: [{"pack_sha256": pack.protocol_sha256, "case_count": len(pack.cases)}
                            for pack in roster] for role, roster in packs.items()},
        "summary": {
            "development_cases": len(rows["development"]), "holdout_cases": len(rows["holdout"]),
            "matched_case_pairs": len(matches),
            "query_reuse_pairs": sum(row["query_match"] for row in matches),
            "material_overlap_pairs": sum(bool(row["material_matches"]) for row in matches),
            "scoring_conflict_pairs": sum(any(item["scoring_conflict"] for item in row["material_matches"])
                                          for row in matches),
            "requires_review": bool(matches),
        },
        "matches": matches, "claim_boundary": CLAIM_BOUNDARY,
    }
    if document_only:
        report.update(
            schema_version=2, protocol_version=DOCUMENT_PROTOCOL_VERSION,
            observation_contract=DOCUMENT_ONLY_CONTRACT,
            claim_boundary=CLAIM_BOUNDARY + " Document-only material excludes structured authority, "
            "status and claim support; differences in these annotations count as grading conflicts. "
            "Duplicate visible text uses local IDs to disambiguate grading only; renames in such "
            "groups may conservatively trigger a conflict.",
        )
    report["report_sha256"] = canonical_sha256(report)
    return report


def verify_mission_split_audit(
    report: Mapping[str, Any], development: Sequence[MissionPack], holdout: Sequence[MissionPack],
    expected_audit_sha256: str | None = None,
    *, observation_profile: str = "structured",
) -> tuple[str, ...]:
    """Verify against both source rosters, optionally bound to an independent pin.

    A saved report's digest alone never substitutes for source recomputation.
    Canonical comparison preserves JSON types (not Python's bool/int equality).
    """
    if expected_audit_sha256 is not None and (
        type(expected_audit_sha256) is not str or not _DIGEST.fullmatch(expected_audit_sha256)
    ):
        return ("expected split-audit digest must be 64 lowercase hexadecimal characters",)
    try:
        expected = audit_mission_splits(development, holdout, observation_profile=observation_profile)
        if not isinstance(report, Mapping) or canonical_sha256(report) != canonical_sha256(expected):
            return (_REPORT_ERROR,)
        if expected_audit_sha256 is not None and expected["report_sha256"] != expected_audit_sha256:
            return ("split audit does not match the independently supplied audit digest",)
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
        return (_REPORT_ERROR,)
    return ()
