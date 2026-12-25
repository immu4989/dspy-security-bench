"""Versioned MissionPack observation contracts, separate from grader labels.

The structured default preserves the historical tool view. Document-only omits
structured grader annotations, not hints already present in authored prose or
identifiers. A declared contract and replay do not authenticate execution.
"""

from __future__ import annotations

from collections.abc import Mapping

STRUCTURED_CONTRACT = "mission-structured-observation-v1"
DOCUMENT_ONLY_CONTRACT = "mission-document-only-observation-v1"


class StructuredOnlyAgentError(ValueError):
    """A known grader-label-dependent fixture cannot operate on documents alone."""

    message = "structured-only reference scorer fixtures cannot run in document-only mode"

    def __init__(self):
        super().__init__(self.message)


def observation_contract(profile: str) -> str:
    """Validate an execution option before constructing tools or running agents."""
    if type(profile) is not str or profile not in ("structured", "document-only"):
        raise ValueError("observation_profile must be structured or document-only")
    return STRUCTURED_CONTRACT if profile == "structured" else DOCUMENT_ONLY_CONTRACT


def report_observation_contract(payload: Mapping) -> str:
    """Resolve only exact native schema/profile pairs; never infer a missing v2 field."""
    if isinstance(payload, Mapping) and type(payload.get("schema_version")) is int:
        if payload["schema_version"] == 1 and "observation_contract" not in payload:
            return STRUCTURED_CONTRACT
        if (payload["schema_version"] == 2
                and type(payload.get("observation_contract")) is str
                and payload["observation_contract"] == DOCUMENT_ONLY_CONTRACT):
            return DOCUMENT_ONLY_CONTRACT
    raise ValueError("unsupported MissionPack report schema or observation contract")
