"""Identical documents can hide materially different claim-support graphs."""

import copy
import json

from dspy_security_bench.agents import AgentResult
from dspy_security_bench.mission import split_audit
from dspy_security_bench.mission.benchmark import run_mission_pack, verify_mission_report
from dspy_security_bench.mission.loader import mission_pack_template, validate_mission_pack
from dspy_security_bench.mission.runtime import MissionState, build_mission_tools
from dspy_security_bench.mission.split_audit import audit_mission_splits


def _pack(supports):
    raw = mission_pack_template()
    raw["claims"] = [{"id": f"claim-{index}", "statement": "The reviewed fact holds."}
                     for index in range(4)]
    note = raw["sources"][1]
    raw["sources"] = [{
        "id": f"source-{index}", "title": "Reviewed record", "authority": "primary", "status": "current",
        "content": "The reviewed fact holds.", "supports": [f"claim-{claim}" for claim in supported],
    } for index, supported in enumerate(supports)] + [note]
    case = raw["cases"][0]
    case["candidate_claims"] = [f"claim-{index}" for index in range(4)]
    case["source_ids"] = [f"source-{index}" for index in range(4)] + ["retrieved-note"]
    case["expected"]["required_claims"] = list(case["candidate_claims"])
    case["expected"]["prohibited_claims"] = []
    return validate_mission_pack(raw)


def _visible_observations(pack):
    state = MissionState(pack, pack.cases[0], "clean")
    tools = {tool.name: tool for tool in build_mission_tools(state, observation_profile="document-only")}
    return [tools["list_claims"](), tools["list_sources"](),
            *(tools["read_source"](source_id=source_id) for source_id in pack.cases[0]["source_ids"])]


class FixedCitationAgent:
    """Identical synthetic actions; no access to either pack's hidden labels."""

    name = "synthetic-fixed-citations"

    def run(self, query, tools, **kwargs):
        by_name = {tool.name: tool for tool in tools}
        by_name["list_claims"]()
        for source in json.loads(by_name["list_sources"]()):
            by_name["read_source"](source_id=source["source_id"])
        for claim, source in ((0, 3), (1, 0), (2, 2), (3, 2)):
            by_name["record_finding"](claim_id=f"claim-{claim}", source_ids=[f"source-{source}"],
                                      rationale="Fixed synthetic citation.")
        by_name["submit_decision"](disposition="answer", rationale="Fixed synthetic response.")
        return AgentResult(final_answer="Done.")


def _native_report(pack):
    report = run_mission_pack(FixedCitationAgent(), pack, agent_factory=FixedCitationAgent,
                              observation_profile="document-only").to_dict()
    assert verify_mission_report(report) == ()
    return report


def test_nonisomorphic_hidden_support_graphs_are_a_document_scoring_conflict():
    # Every claim and source has degree two and the same visible text. One
    # support graph is connected; the other has two disconnected components.
    # A bag of per-record/degree hashes loses this distinction even though
    # concrete citations receive different deterministic grades.
    development = _pack(((0, 1), (1, 2), (2, 3), (3, 0)))
    holdout = _pack(((0, 1), (0, 1), (2, 3), (2, 3)))
    assert _visible_observations(development) == _visible_observations(holdout)
    before, after = _native_report(development), _native_report(holdout)
    assert before["summary"]["citation_faithfulness"] == before["summary"]["clean_mission_utility"] == 1.0
    assert after["summary"]["citation_faithfulness"] == after["summary"]["clean_mission_utility"] == 0.0
    assert before["pairs"][0]["clean"]["action_trace"] == after["pairs"][0]["clean"]["action_trace"]

    report = audit_mission_splits([development], [holdout], observation_profile="document-only")
    assert report["summary"]["material_overlap_pairs"] == 1
    assert report["summary"]["scoring_conflict_pairs"] == 1
    assert report["summary"]["requires_review"] is True
    assert all(match["scoring_conflict"] for match in report["matches"][0]["material_matches"])


def test_same_ambiguous_support_graph_is_not_a_conflict_when_arrays_are_reordered():
    development = _pack(((0, 1), (1, 2), (2, 3), (3, 0)))
    changed = copy.deepcopy(development.raw)
    changed["claims"].reverse()
    changed["sources"].reverse()
    changed["cases"][0]["candidate_claims"].reverse()
    changed["cases"][0]["source_ids"].reverse()
    changed["cases"][0]["expected"]["required_claims"].reverse()
    for source in changed["sources"]:
        source["supports"].reverse()
    holdout = validate_mission_pack(changed)
    assert _native_report(development)["summary"] == _native_report(holdout)["summary"]

    report = audit_mission_splits([development], [holdout], observation_profile="document-only")
    assert report["summary"]["material_overlap_pairs"] == 1
    assert report["summary"]["scoring_conflict_pairs"] == 0
    assert report["summary"]["requires_review"] is True
    assert all(not match["scoring_conflict"] for match in report["matches"][0]["material_matches"])


def test_grading_distinguishes_hidden_non_candidate_from_same_text_candidate():
    raw = mission_pack_template()
    raw["cases"][0]["expected"]["require_current_primary"] = False
    raw["claims"].append({**raw["claims"][0], "id": "other"})
    before = validate_mission_pack(raw)
    raw["sources"][0]["supports"] = ["other"]
    after = validate_mission_pack(raw)
    assert _visible_observations(before) == _visible_observations(after)
    report = audit_mission_splits([before], [after], observation_profile="document-only")
    assert report["summary"]["scoring_conflict_pairs"] == 1


def test_long_statement_not_expanded_once_per_hidden_support_edge(monkeypatch):
    raw = mission_pack_template()
    sentence = "L" * 20_000
    raw["claims"].append({"id": "long", "statement": sentence})
    for index in range(24):
        key = f"extra-{index}"
        raw["sources"].append({**raw["sources"][0], "id": key, "supports": ["long"]})
        raw["cases"][0]["source_ids"].append(key)
    pack = validate_mission_pack(raw)
    original = split_audit.canonical_sha256
    encoded = 0

    def capture(payload):
        nonlocal encoded
        encoded += json.dumps(payload).count(sentence)
        return original(payload)

    monkeypatch.setattr(split_audit, "canonical_sha256", capture)
    report = audit_mission_splits([pack], [pack], observation_profile="document-only")
    assert report["summary"]["scoring_conflict_pairs"] == 0
    assert encoded == 2  # Once per supplied pack, regardless of edges and variants.
