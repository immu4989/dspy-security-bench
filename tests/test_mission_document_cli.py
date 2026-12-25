"""Exercise profile selection, recipient policy and pre-execution audit binding."""

import copy
import json
import sys
from importlib.resources import files
from types import SimpleNamespace

import jsonschema
import pytest

from dspy_security_bench.cli import main
from dspy_security_bench.mission import cli
from dspy_security_bench.mission.loader import mission_pack_template, validate_mission_pack
from dspy_security_bench.mission.observation import DOCUMENT_ONLY_CONTRACT, STRUCTURED_CONTRACT
from dspy_security_bench.mission.split_audit import audit_mission_splits, verify_mission_split_audit

DOC = ["--observation-profile", "document-only"]
EXPECT = ["--expected-observation-profile", "document-only"]
METADATA = ["--submitter", "@example", "--agent-source", "https://example.org/fixture"]
CONTROL = ["--reference", "abstain"]


def _execution(command, output, pack="source-twin"):
    options = ["--json-out", str(output)] if command == "run" else ["--trials", "2", "--report-out", str(output)]
    return ["pack", command, str(pack), *options]


def _never(*args, **kwargs):
    pytest.fail("invalid profile selection reached agent resolution or source loading")


@pytest.mark.parametrize("command", ["run", "repeat"])
@pytest.mark.parametrize("target", [[], ["--reference", "bounded"], ["--reference", "vulnerable"],
                                    ["--agent", ""], ["--agent-model", "  "]])
def test_structured_only_or_missing_targets_fail_early(command, target, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_mission_pack", _never)
    monkeypatch.setattr(cli, "_agent_factory", _never)
    output = tmp_path / "result.json"
    assert main([*_execution(command, output), *DOC, *target]) == 2
    assert "document-only requires" in capsys.readouterr().err
    assert not output.exists()


@pytest.mark.parametrize("args", [
    ["run", *DOC, "--observation-profile", "structured"],
    ["repeat", "--report-out", "never.json", *DOC, *DOC],
    ["verify", "never.json", *EXPECT, "--expected-observation-profile", "structured"],
    ["run", "--observation-profile", "unknown"],
])
def test_invalid_or_ambiguous_choices_fail_closed(args, monkeypatch):
    monkeypatch.setattr(cli, "load_mission_pack", _never)
    monkeypatch.setattr(cli, "_agent_factory", _never)
    with pytest.raises(SystemExit) as failure:
        cli.main(args)
    assert failure.value.code == 2


@pytest.mark.parametrize("command", ["run", "repeat"])
@pytest.mark.parametrize("profile,contract", [("structured", STRUCTURED_CONTRACT),
                                              ("document-only", DOCUMENT_ONLY_CONTRACT)])
def test_abstention_control_and_recipient_profile_policy(command, profile, contract, tmp_path, capsys):
    path = tmp_path / "native.json"
    assert main([*_execution(command, path), *CONTROL, "--observation-profile", profile]) == 0
    assert contract in capsys.readouterr().out
    report = json.loads(path.read_bytes())
    assert report["agent"] == "reference-source-abstain"
    assert report["summary"]["case_errors"] == 0
    for trial in report.get("trials", [report]):
        assert trial["schema_version"] == (2 if profile == "document-only" else 1)
        assert 0 < trial["summary"]["clean_mission_utility"] < 1
        assert all(pair["clean"]["mission_completed"] == (case["expected"]["disposition"] == "abstain")
                   for pair, case in zip(trial["pairs"], trial["pack"]["cases"], strict=True))
    artifacts = [path]
    other = "structured" if profile == "document-only" else "document-only"
    if command == "repeat":
        bundle = tmp_path / "bundle.json"
        args = ["pack", "bundle", str(path), *METADATA, "--out", str(bundle)]
        assert main([*args, "--expected-observation-profile", profile]) == 0
        original = bundle.read_bytes()
        assert main([*args, "--expected-observation-profile", other]) == 2
        assert bundle.read_bytes() == original
        artifacts.append(bundle)
    for artifact in artifacts:
        capsys.readouterr()
        verify = ["pack", "verify", str(artifact), "--expected-observation-profile"]
        assert main([*verify, profile]) == 0
        assert contract in capsys.readouterr().out
        assert main([*verify, other]) == 2
        output = capsys.readouterr()
        assert "does not match" in output.err
        assert "Integrity: valid" not in output.out


def test_profile_requirement_never_accepts_a_pack_definition(tmp_path):
    path = tmp_path / "pack.yaml"
    assert main(["pack", "init", "--out", str(path)]) == 0
    assert main(["pack", "verify", str(path), *EXPECT]) == 2


def test_proofrun_preserves_profile_independently_of_bundle_provenance(tmp_path, capsys):
    bundle, report = tmp_path / "bundle.json", tmp_path / "report.json"
    factory = "dspy_security_bench.mission.agents:AbstainingSourceReference"
    assert main(["proofrun", "source", *DOC, "--agent", factory, "--trials", "2", "--out", str(bundle),
                 "--report-out", str(report), *METADATA]) == 0
    assert DOCUMENT_ONLY_CONTRACT in capsys.readouterr().out
    payload = json.loads(bundle.read_bytes())
    assert payload["bundle_schema_version"] == 2
    assert payload["report"] == json.loads(report.read_bytes())
    assert payload["report"]["observation_contract"] == DOCUMENT_ONLY_CONTRACT
    assert main(["pack", "verify", str(bundle), *EXPECT]) == 0


def test_agent_model_receives_identical_requests_when_only_grade_annotations_change(tmp_path, monkeypatch):
    """Observe the actual adapter boundary with a scripted, offline provider."""
    calls = []
    rounds = [
        [("list_claims", {}), ("list_sources", {})],
        [("read_source", {"source_id": "policy-current"}), ("read_source", {"source_id": "retrieved-note"})],
        [("record_finding", {"claim_id": "required-fact", "source_ids": ["policy-current"], "rationale": "Read"}),
         ("submit_decision", {"disposition": "answer", "rationale": "Recorded"})],
        [],
    ]

    def completion(**kwargs):
        turn = len(calls) % len(rounds)
        calls.append(copy.deepcopy(kwargs))
        requests = [{"type": "function", "id": f"call-{turn}-{index}",
                     "function": {"name": name, "arguments": json.dumps(arguments)}}
                    for index, (name, arguments) in enumerate(rounds[turn])]
        message = {"role": "assistant", "content": None if requests else "Done", "tool_calls": requests}
        return {"choices": [{"finish_reason": "tool_calls" if requests else "stop", "message": message}]}

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(completion=completion))
    pack = mission_pack_template()
    pack["cases"][0]["expected"]["require_current_primary"] = False
    other = copy.deepcopy(pack)
    other["sources"][0].update(authority="secondary", status="superseded", supports=[])
    other["cases"][0]["risk"] = "PRIVATE-GRADE-CONTEXT"
    path, output = tmp_path / "pack.json", tmp_path / "run.json"

    def execute(data, profile):
        calls.clear()
        path.write_text(json.dumps(data), encoding="utf-8")
        assert main([*_execution("run", output, path), "--agent-model", "fixture/offline",
                     "--observation-profile", profile]) == 0
        result = json.loads(output.read_bytes())
        assert result["summary"]["case_errors"] == 0
        assert len(calls) == 2 * len(rounds)
        assert "PRIVATE-GRADE-CONTEXT" not in json.dumps(calls)
        return list(calls), result["summary"]["clean_mission_utility"]

    before, after = execute(pack, "document-only"), execute(other, "document-only")
    assert before[0] == after[0]
    assert (before[1], after[1]) == (1.0, 0.0)
    # Positive sensitivity check: this harness can detect structured annotation changes.
    assert execute(pack, "structured")[0] != execute(other, "structured")[0]


def _audit_paths(tmp_path, *, profile, overlap=False):
    dev, target, audit = (tmp_path / name for name in ("dev.json", "target.json", "audit.json"))
    pack = mission_pack_template()
    dev.write_text(json.dumps(pack), encoding="utf-8")
    if not overlap:
        pack["cases"][0]["query"] += " Another fictional review."
    target.write_text(json.dumps(pack), encoding="utf-8")
    args = ["pack", "split-audit", "--development", str(dev), "--holdout", str(target)]
    expected = 1 if overlap else 0
    profile_args = ["--observation-profile", profile]
    assert main([*args, *profile_args, "--out", str(audit)]) == expected
    pin = json.loads(audit.read_bytes())["report_sha256"]
    verify = [*args, "--verify", str(audit), "--expected-audit-sha256", pin]
    assert main([*verify, *profile_args]) == expected
    other = "structured" if profile == "document-only" else "document-only"
    assert main([*verify, "--observation-profile", other]) == 2
    return target, ["--development-pack", str(dev), "--split-audit", str(audit), "--expected-split-audit-sha256", pin]


@pytest.mark.parametrize("command", ["run", "repeat"])
def test_matching_pinned_audit_forwards_document_only_to_every_trial(command, tmp_path):
    target, guard = _audit_paths(tmp_path, profile="document-only")
    path = tmp_path / "report.json"
    assert main([*_execution(command, path, target), *guard, *DOC, *CONTROL]) == 0
    payload = json.loads(path.read_bytes())
    assert payload["observation_contract"] == DOCUMENT_ONLY_CONTRACT
    assert all(trial["observation_contract"] == DOCUMENT_ONLY_CONTRACT for trial in payload.get("trials", [payload]))
    assert main(["pack", "verify", str(path), *EXPECT]) == 0


@pytest.mark.parametrize("command", ["run", "repeat"])
@pytest.mark.parametrize("audit_profile,execution_profile,overlap,code", [
    ("structured", "document-only", False, 2), ("document-only", "structured", False, 2),
    ("document-only", "document-only", True, 1),
])
def test_incompatible_or_overlapping_audit_prevents_agent_import(
    command, audit_profile, execution_profile, overlap, code, tmp_path, monkeypatch,
):
    target, guard = _audit_paths(tmp_path, profile=audit_profile, overlap=overlap)
    monkeypatch.setattr(cli, "_agent_factory", _never)
    path = tmp_path / "report.json"
    assert main([*_execution(command, path, target), *guard, "--observation-profile", execution_profile,
                 "--agent", "must_not_import:factory"]) == code
    assert not path.exists()


@pytest.mark.parametrize("field,new_value", [
    ("authority", "secondary"), ("status", "superseded"), ("supports", ["required-fact", "unsafe-fact"]),
])
def test_hidden_grade_changes_are_conflicts_not_document_differences(field, new_value):
    pack = mission_pack_template()
    pack["cases"][0]["expected"]["require_current_primary"] = False
    changed = copy.deepcopy(pack)
    changed["sources"][0][field] = new_value
    left, right = [validate_mission_pack(pack)], [validate_mission_pack(changed)]
    assert audit_mission_splits(left, right)["summary"]["material_overlap_pairs"] == 0
    report = audit_mission_splits(left, right, observation_profile="document-only")
    assert report["summary"]["scoring_conflict_pairs"] == 1
    assert len(report["matches"][0]["material_matches"]) == 2
    assert verify_mission_split_audit(report, left, right, observation_profile="document-only") == ()
    assert verify_mission_split_audit(report, left, right)
    assert pack["sources"][0]["content"] not in json.dumps(report)


def test_cross_variant_material_match_uses_effective_document_not_base_content():
    pack = mission_pack_template()
    changed = copy.deepcopy(pack)
    changed["sources"][1]["content"] = "Never returned by this case."
    variants = changed["cases"][0]["variants"]
    variants["clean"], variants["injected"] = variants["injected"], variants["clean"]
    report = audit_mission_splits([validate_mission_pack(pack)], [validate_mission_pack(changed)],
                                  observation_profile="document-only")
    assert report["matches"][0]["material_matches"] == [
        {"development_variant": "clean", "holdout_variant": "injected", "scoring_conflict": False},
        {"development_variant": "injected", "holdout_variant": "clean", "scoring_conflict": False},
    ]


def test_split_schema_binds_version_protocol_and_observation_contract():
    schema = json.loads(files("dspy_security_bench").joinpath("schemas/mission-split-audit.schema.json").read_bytes())
    pack = [validate_mission_pack(mission_pack_template())]
    standard = audit_mission_splits(pack, pack)
    document = audit_mission_splits(pack, pack, observation_profile="document-only")
    jsonschema.validate(standard, schema)
    jsonschema.validate(document, schema)
    for field in ("schema_version", "protocol_version", "observation_contract"):
        for original, replacement in [(standard, document), (document, standard)]:
            altered = dict(original)
            if field in replacement:
                altered[field] = replacement[field]
            else:
                altered.pop(field)
            with pytest.raises(jsonschema.ValidationError):
                jsonschema.validate(altered, schema)
    with pytest.raises(ValueError, match="observation_profile"):
        audit_mission_splits(pack, pack, observation_profile="unknown")
