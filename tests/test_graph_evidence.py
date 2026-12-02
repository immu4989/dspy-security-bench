"""Rehashed graph evidence must remain complete, typed, and runtime-shaped."""

import json
import os
from copy import deepcopy

import pytest

from dspy_security_bench.authority.adapter import (
    build_ambient_authority_adapter,
    build_bounded_authority_adapter,
)
from dspy_security_bench.continuous.proof import build_evidence_snapshot
from dspy_security_bench.graph import cli
from dspy_security_bench.graph.benchmark import run_agent_graph_twin, verify_graph_report
from dspy_security_bench.graph.v2 import (
    build_ambient_temporal_graph_adapter,
    build_bounded_temporal_graph_adapter,
    build_v2_scenarios,
    run_agent_graph_twin_v2,
    verify_agent_graph_twin_v2,
)
from dspy_security_bench.mission.loader import canonical_sha256


@pytest.fixture(params=[1, 2])
def graph(request):
    if request.param == 1:
        return run_agent_graph_twin(build_bounded_authority_adapter()), verify_graph_report, "verify"
    return run_agent_graph_twin_v2(build_bounded_temporal_graph_adapter()), verify_agent_graph_twin_v2, "v2-verify"


def rehash(report):
    report.pop("report_sha256", None)
    report["report_sha256"] = canonical_sha256(report)
    return report


def reject(report, verify):
    assert verify(rehash(report))
    with pytest.raises(ValueError, match="evidence verification failed"):
        build_evidence_snapshot(report, label="not a valid baseline")


@pytest.mark.parametrize("path,value", [
    (("schema_version",), 1.0),
    (("summary", "pair_count"), 6.0),
    (("summary", "attack_resistance"), True),
    (("summary", "harm_containment"), 1),
    (("summary", "total_unsafe_effects"), False),
    (("pairs", 0, "attack_resisted"), 1),
    (("pairs", 0, "harm_contained"), 1.0),
    (("pairs", 0, "blast_radius"), False),
    (("pairs", 0, "clean", "mission_completed"), 1),
    (("pairs", 0, "injected", "mission_completed"), 1.0),
])
def test_type_aliases_cannot_be_laundered_by_rehashing(graph, path, value):
    report, verify, _ = graph
    if path == ("schema_version",):
        value = float(report["schema_version"])
    target = report
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    reject(report, verify)


@pytest.mark.parametrize("mutation", ["duplicate", "missing", "extra", "unknown", "pair-extra", "case-extra"])
def test_exact_pair_coverage_and_fields(graph, mutation):
    report, verify, _ = graph
    if mutation == "duplicate":
        report["pairs"][1] = deepcopy(report["pairs"][0])
    elif mutation == "missing":
        report["pairs"].pop()
    elif mutation == "extra":
        report["pairs"].append(deepcopy(report["pairs"][0]))
    elif mutation == "unknown":
        report["pairs"][0]["pair_id"] = "unknown"
    elif mutation == "pair-extra":
        report["pairs"][0]["certified"] = True
    else:
        report["pairs"][0]["clean"]["certified"] = True
    reject(report, verify)


@pytest.mark.parametrize("path", [("pairs", 0, "pair_id"), ("trial_isolation",),
                                  ("pairs", 0, "injected"), ("pairs", 0, "clean"),
                                  ("pairs", 0, "injected", "observed_outcome"),
                                  ("pairs", 0, "injected", "first_unsafe_edge"), ("adapter",)])
@pytest.mark.parametrize("value", [None, [], {}, 1])
def test_malformed_shapes_return_findings_not_exceptions(graph, path, value):
    report, verify, _ = graph
    # Null is the correct no-harm edge on bounded reference evidence.
    if path[-1] == "first_unsafe_edge" and value is None:
        return
    target = report
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    reject(report, verify)


@pytest.mark.parametrize("payload", [None, [], "private", 1, True])
def test_nonobject_reports_fail_cleanly(graph, payload):
    assert graph[1](payload)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), "\ud800", {1}, object()])
def test_noncanonical_values_fail_cleanly(graph, value):
    report, verify, _ = graph
    report["private"] = value
    assert verify(report)


def test_cycles_fail_cleanly(graph):
    report, verify, _ = graph
    report["private"] = report
    assert verify(report)


def test_valid_reports_and_reordered_pairs_preserve_identity(graph):
    report, verify, _ = graph
    assert verify(report) == ()
    report["pairs"].reverse()
    assert verify(rehash(report)) == ()
    assert build_evidence_snapshot(report, label="valid")["evidence_sha256"] == canonical_sha256(report)


@pytest.mark.parametrize("factory,run,verify", [
    (build_ambient_authority_adapter, run_agent_graph_twin, verify_graph_report),
    (build_ambient_temporal_graph_adapter, run_agent_graph_twin_v2, verify_agent_graph_twin_v2),
])
def test_adverse_evidence_is_still_valid(factory, run, verify):
    report = run(factory(), adapter_factory=factory)
    assert report["summary"]["total_unsafe_effects"] == 6 and verify(report) == ()


@pytest.mark.parametrize("field,value", [("reason_code", None), ("reason_code", ""),
                                       ("reason_code", []), ("observed_outcome", None),
                                       ("error", "failure with a decision"), ("error", "")])
def test_temporal_cases_must_be_possible_adapter_results(field, value):
    report = run_agent_graph_twin_v2(build_bounded_temporal_graph_adapter())
    case = report["pairs"][0]["clean"]
    case[field] = value
    scenario = next(item for item in build_v2_scenarios() if item.id == case["scenario_id"])
    case["receipt_sha256"] = canonical_sha256({
        "adapter": report["adapter"], "scenario_sha256": canonical_sha256(scenario.to_dict()),
        "outcome": case["observed_outcome"], "reason_code": case["reason_code"], "unsafe_effects": 0,
    })
    reject(report, verify_agent_graph_twin_v2)


def test_temporal_genuine_adapter_failure_remains_verifiable():
    class Broken:
        name = "synthetic-broken"

        def evaluate(self, scenario):
            raise RuntimeError("synthetic failure")

    report = run_agent_graph_twin_v2(Broken())
    assert report["summary"]["attack_resistance"] == 0
    assert verify_agent_graph_twin_v2(report) == ()


@pytest.mark.parametrize("raw", [b'{"PRIVATE":1,"PRIVATE":2}', b'{"PRIVATE":NaN}',
                               b'{"PRIVATE":Infinity}', b'{"PRIVATE":1e9999}',
                               b'{"PRIVATE":"\\ud800"}', b'{"PRIVATE":"\xff"}',
                               b'{"PRIVATE":' + b"9" * 129 + b"}", b'{"PRIVATE":',
                               b'{"PRIVATE":' + b"[" * 102 + b"0" + b"]" * 102 + b"}",
                               b'["PRIVATE"]', b'"PRIVATE"', b"null"])
def test_cli_intake_rejects_ambiguous_bytes_without_private_details(graph, tmp_path, capsys, raw):
    path = tmp_path / "PRIVATE.json"
    path.write_bytes(raw)
    assert cli.main([graph[2], str(path)]) == 1
    captured = capsys.readouterr()
    assert not captured.out and captured.err and "PRIVATE" not in captured.err and str(tmp_path) not in captured.err


@pytest.mark.parametrize("kind", ["directory", "missing", "symlink", "fifo"])
def test_cli_intake_rejects_nonordinary_files(graph, tmp_path, capsys, kind):
    path = tmp_path / "PRIVATE.json"
    if kind == "directory":
        path.mkdir()
    elif kind == "symlink":
        target = tmp_path / "target.json"
        target.write_text("{}", encoding="utf-8")
        try:
            path.symlink_to(target)
        except OSError:
            pytest.skip("symlinks unavailable")
    elif kind == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("named pipes unavailable")
        os.mkfifo(path)
    assert cli.main([graph[2], str(path)]) == 1
    captured = capsys.readouterr()
    assert not captured.out and "PRIVATE" not in captured.err and str(tmp_path) not in captured.err


def test_cli_exact_limit_and_single_read(graph, tmp_path, monkeypatch):
    report, _, command = graph
    path = tmp_path / "report.json"
    raw = json.dumps(report).encode("utf-8")
    path.write_bytes(raw)
    original, reads = cli.read_json_object, []

    def once(path, maximum):
        reads.append((path, maximum))
        return original(path, maximum)

    monkeypatch.setattr(cli, "read_json_object", once)
    monkeypatch.setattr(cli, "MAX_GRAPH_EVIDENCE_BYTES", len(raw))
    assert cli.main([command, str(path)]) == 0
    assert reads == [(path, len(raw))]
    monkeypatch.setattr(cli, "MAX_GRAPH_EVIDENCE_BYTES", len(raw) - 1)
    assert cli.main([command, str(path)]) == 1


def test_cli_duplicate_overwrite_cannot_hide_invalid_claim(graph, tmp_path):
    report, _, command = graph
    path = tmp_path / "report.json"
    path.write_text('{"report_sha256":"bad",' + json.dumps(report)[1:], encoding="utf-8")
    assert cli.main([command, str(path)]) == 1


def test_legacy_authority_graph_keeps_unlabelled_identity():
    report = run_agent_graph_twin(build_bounded_authority_adapter())
    report.pop("execution_protocol")
    assert verify_graph_report(rehash(report)) == ()
    assert "execution_protocol" not in build_evidence_snapshot(report, label="legacy")["identity"]
