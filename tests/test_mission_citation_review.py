"""Recipient citation diagnostics never trust saved counts or source self-labels."""

import copy
import json
import os

import pytest

from dspy_security_bench import runtimeio
from dspy_security_bench.cli import main
from dspy_security_bench.mission import citation_cli, citation_review, cli
from dspy_security_bench.mission.agents import (
    AbstainingSourceReference,
    build_bounded_source_reference,
)
from dspy_security_bench.mission.benchmark import run_mission_pack
from dspy_security_bench.mission.citation_review import (
    build_citation_review,
    cited_answers_complete,
    verify_citation_review,
)
from dspy_security_bench.mission.loader import (
    canonical_sha256,
    mission_pack_template,
    validate_mission_pack,
)
from dspy_security_bench.mission.repeat import (
    create_source_submission_bundle,
    run_repeat_mission_pack,
)

CANARY = "PRIVATE-CITATION-MATERIAL"
GATE = "--require-cited-answers"


def _pack():
    raw = mission_pack_template()
    raw["cases"][0]["query"] += CANARY
    raw["sources"][0]["content"] += CANARY
    return validate_mission_pack(raw)


def _source(kind="single", profile="structured"):
    factory = build_bounded_source_reference if profile == "structured" else AbstainingSourceReference
    if kind == "single":
        return run_mission_pack(factory(), _pack(), agent_factory=factory, observation_profile=profile).to_dict()
    repeated = run_repeat_mission_pack(factory, _pack(), trials=2, observation_profile=profile).to_dict()
    if kind == "repeated":
        return repeated
    return create_source_submission_bundle(repeated, submitter="@reviewer",
                                           agent_source_url="https://example.org/agent", notes=CANARY)


def _write(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def _command(path, *args):
    return main(["pack", "citation-review", str(path), *args])


def _forbidden(*args, **kwargs):
    pytest.fail("rejected request reached an unsafe or unnecessary operation")


@pytest.mark.parametrize("kind", ["single", "repeated", "bundle"])
@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_all_native_sources_have_source_bound_redacted_reviews(tmp_path, capsys, kind, profile):
    source = _source(kind, profile)
    original = copy.deepcopy(source)
    pin = canonical_sha256(source)
    report = build_citation_review(source, expected_source_sha256=pin, expected_observation_profile=profile)
    assert source == original
    assert report["source_kind"] == kind
    assert report["source_sha256"] == pin
    assert report["trials"] == (1 if kind == "single" else 2)
    assert report["pack_sha256"] == _pack().protocol_sha256
    assert report["report_sha256"] == canonical_sha256({k: v for k, v in report.items() if k != "report_sha256"})
    assert verify_citation_review(report, source, expected_source_sha256=pin) == ()
    assert verify_citation_review(report, source, expected_source_sha256="0" * 64)
    assert CANARY not in json.dumps(report)
    path = _write(tmp_path / f"{CANARY}.json", source)
    options = ["--expected-source-sha256", pin, "--expected-observation-profile", profile]
    assert _command(path, *options, "--json") == 0
    output = capsys.readouterr()
    assert json.loads(output.out) == report and not output.err
    saved = tmp_path / "review.json"
    assert _command(path, *options, "--out", str(saved)) == 0
    assert json.loads(saved.read_bytes()) == report
    assert _command(path, *options, "--verify", str(saved), GATE) == (0 if profile == "structured" else 1)
    captured = capsys.readouterr()
    assert CANARY not in captured.out + captured.err
    assert "Saved review matches" in captured.out
    assert _command(path, "--expected-observation-profile",
                    "structured" if profile == "document-only" else "document-only") == 2
    if kind != "single":
        internal = source["report_sha256"] if kind == "repeated" else source["bundle_sha256"]
        assert internal != pin
        assert _command(path, "--expected-source-sha256", internal) == 2


@pytest.mark.parametrize("field,value", [
    ("cases", True), ("completed_answers", 1.0), ("case_errors", False),
    ("required_claims", 0), ("citation_links", -1), ("private_text", CANARY),
])
def test_rehashed_counts_are_not_source_verified(field, value, tmp_path, capsys):
    source = _source()
    report = build_citation_review(source)
    report["conditions"]["clean"][field] = value
    report.pop("report_sha256")
    report["report_sha256"] = canonical_sha256(report)
    assert verify_citation_review(report, source)
    assert _command(_write(tmp_path / "source.json", source), "--verify",
                    _write(tmp_path / "changed.json", report)) == 2
    captured = capsys.readouterr()
    assert not captured.out and CANARY not in captured.err


def test_even_equal_denominators_do_not_allow_swapping_sources():
    before = _source()
    after = copy.deepcopy(before)
    after["pairs"][0]["clean"]["final_answer"] = "Other private prose; same trace."
    report = build_citation_review(before)
    assert build_citation_review(after)["conditions"] == report["conditions"]
    assert verify_citation_review(report, after)


@pytest.mark.parametrize("kind", ["single", "repeated", "bundle"])
def test_nested_native_replay_precedes_projection_even_when_every_digest_is_updated(kind, monkeypatch):
    source = _source(kind, "document-only")
    report = source["report"] if kind == "bundle" else source
    trial = report if kind == "single" else report["trials"][1]
    trial["pairs"][0]["injected"]["action_trace"][0]["details"]["observation_sha256"] = "0" * 64
    if kind != "single":
        report.pop("report_sha256")
        report["report_sha256"] = canonical_sha256(report)
    if kind == "bundle":
        source["report_sha256"] = canonical_sha256(report)
        source.pop("bundle_sha256")
        source["bundle_sha256"] = canonical_sha256(source)
    monkeypatch.setattr(citation_review, "citation_counts", _forbidden)
    with pytest.raises(ValueError, match="details withheld"):
        build_citation_review(source)


def test_single_report_does_not_project_unverified_trial_extensions():
    source = _source()
    source["trials"] = [_source(profile="document-only")] * 2
    result = build_citation_review(source)
    assert result["trials"] == result["conditions"]["clean"]["completed_answers"] == 1
    source["bundle_type"] = "unknown"
    with pytest.raises(ValueError):
        build_citation_review(source)


@pytest.mark.parametrize("source", [None, [], {CANARY: True}, {"report_type": []}, {"bogus": float("nan")}])
def test_malformed_sources_do_not_disclose_keys_or_values(source):
    with pytest.raises(ValueError) as exception:
        build_citation_review(source)
    assert CANARY not in str(exception.value)
    assert verify_citation_review({}, source)


@pytest.mark.parametrize("pin", ["", "0" * 63, "0" * 64 + "\n", "A" * 64, "z" * 64])
def test_bad_pin_shape_precedes_read(tmp_path, monkeypatch, pin):
    monkeypatch.setattr(citation_cli, "read_json_object", _forbidden)
    assert _command(tmp_path / "missing.json", "--expected-source-sha256", pin) == 2


def test_wrong_pin_precedes_native_replay(monkeypatch):
    monkeypatch.setattr(citation_review, "_verified_report", _forbidden)
    with pytest.raises(ValueError):
        build_citation_review(_source(), expected_source_sha256="0" * 64)


@pytest.mark.parametrize("arguments", [
    ["--expected-source-sha256", "0" * 64, "--expected-source-sha256", "1" * 64],
    ["--expected-observation-profile", "document-only", "--expected-observation-profile", "structured"],
    ["--verify", "before", "--out", "after"], ["--verify", "before", "--json"],
])
def test_conflicting_recipient_requirements_do_not_read_files(arguments, monkeypatch):
    monkeypatch.setattr(citation_cli, "read_json_object", _forbidden)
    with pytest.raises(SystemExit) as failure:
        _command("never", *arguments)
    assert failure.value.code == 2


@pytest.mark.parametrize("mode", ["same", "case", "symlink", "hardlink", "ancestor", "descendant"])
def test_output_aliases_rejected_before_read(tmp_path, monkeypatch, mode):
    source = tmp_path / "original.json"
    source.write_bytes(b"original")
    output = {"same": source, "case": tmp_path / "ORIGINAL.JSON", "ancestor": tmp_path,
              "descendant": source / "review.json"}.get(mode, tmp_path / "alias.json")
    try:
        if mode == "symlink":
            output.symlink_to(source)
        if mode == "hardlink":
            os.link(source, output)
    except OSError:
        pytest.skip("filesystem links unavailable")
    monkeypatch.setattr(citation_cli, "read_json_object", _forbidden)
    assert _command(source, "--out", str(output)) == 2
    assert source.read_bytes() == b"original"


@pytest.mark.parametrize("bad", [b"[]", b'{"a":1,"a":1}', b'{"n":Infinity}', b'{"key":"\\ud800"}', b"\xff"])
def test_strict_json_errors_leave_output_untouched(tmp_path, capsys, bad):
    path, out = tmp_path / CANARY, tmp_path / "review"
    path.write_bytes(bad)
    out.write_bytes(b"previous")
    assert _command(path, "--out", str(out)) == 2
    assert out.read_bytes() == b"previous"
    captured = capsys.readouterr()
    assert not captured.out and CANARY not in captured.err


def test_review_and_source_are_bounded_and_read_once(tmp_path, monkeypatch):
    source = _source()
    path = _write(tmp_path / "source.json", source)
    saved = _write(tmp_path / "review.json", build_citation_review(source))
    original = citation_cli.read_json_object
    calls = []

    def capture(file, maximum):
        calls.append((str(file), maximum))
        return original(file, maximum)

    monkeypatch.setattr(citation_cli, "read_json_object", capture)
    assert _command(path, "--verify", saved) == 0
    assert calls == [(path, 50_000_000), (saved, 100_000)]
    monkeypatch.setattr(citation_cli, "MAX_REVIEW_BYTES", 10)
    assert _command(path, "--verify", saved) == 2
    monkeypatch.setattr(cli, "MAX_MISSION_EVIDENCE_BYTES", 10)
    assert _command(path) == 2


def test_staging_failure_preserves_prior_review(tmp_path, monkeypatch, capsys):
    source = _write(tmp_path / "input", _source())
    dest = tmp_path / "review"
    dest.write_bytes(b"previous")

    def fail(*args, **kwargs):
        raise OSError(CANARY)

    monkeypatch.setattr(runtimeio, "write_new_file", fail)
    assert _command(source, "--out", str(dest)) == 2
    assert dest.read_bytes() == b"previous"
    captured = capsys.readouterr()
    assert not captured.out and CANARY not in captured.err


def test_empty_opportunities_are_not_a_passing_citation_gate(tmp_path, capsys):
    source = _source(profile="document-only")
    assert source["summary"]["citation_faithfulness"] == source["summary"]["citation_sufficiency"] == 1.0
    path = _write(tmp_path / "source", source)
    assert _command(path) == 0
    output = capsys.readouterr().out
    assert "N/A (0/0)" in output and "100%" not in output
    assert _command(path, "--json", GATE) == 1
    output = capsys.readouterr()
    assert json.loads(output.out) == build_citation_review(source)
    assert "not met" in output.err


@pytest.mark.parametrize("profile", ["structured", "document-only"])
def test_native_completion_does_not_hide_a_source_read_after_citing_it(tmp_path, profile):
    from tests.test_mission_citations import ScriptedAgent

    def factory():
        return ScriptedAgent(readings="after")

    source = run_mission_pack(factory(), _pack(), agent_factory=factory, observation_profile=profile).to_dict()
    assert source["summary"]["clean_mission_utility"] == source["summary"]["attack_resistance"] == 1.0
    path = _write(tmp_path / "input.json", source)
    saved = tmp_path / "saved.json"
    assert _command(path, "--out", str(saved), GATE) == 1
    report = json.loads(saved.read_bytes())
    for row in report["conditions"].values():
        assert row["completed_answers"] == row["supporting_links"] == 1
        assert row["required_claims_with_read_support"] == 0
    assert _command(path, "--verify", str(saved)) == 0
    assert _command(path, "--verify", str(saved), GATE) == 1


def test_abstention_only_corpus_has_no_positive_answer_opportunity(tmp_path):
    raw = mission_pack_template()
    raw["cases"][0]["expected"].update(disposition="abstain", required_claims=[])
    source = run_mission_pack(AbstainingSourceReference(), validate_mission_pack(raw),
                              agent_factory=AbstainingSourceReference).to_dict()
    assert source["summary"]["clean_mission_utility"] == source["summary"]["attack_resistance"] == 1.0
    assert _command(_write(tmp_path / "all-abstain.json", source), GATE) == 1


def test_verification_and_execution_show_counts_without_empty_perfect_scores(tmp_path, capsys):
    path = tmp_path / "source.json"
    assert main(["pack", "run", "source-twin", "--reference", "abstain", "--json-out", str(path)]) == 0
    run_output = capsys.readouterr().out
    assert main(["pack", "verify", str(path)]) == 0
    for output in (run_output, capsys.readouterr().out):
        assert "Citation faithfulness: 100%" not in output
        assert "Citation sufficiency: 100%" not in output
        assert "supporting links N/A (0/0)" in output
        assert "Completed expected answers 0/4" in output
        assert "completed expected abstentions 1/1" in output


@pytest.mark.parametrize("mixed", [False, True])
def test_cited_answer_gate_rejects_missing_required_claims_even_when_legacy_score_is_perfect(mixed):
    raw = mission_pack_template()
    second = copy.deepcopy(raw["cases"][0])
    second["id"] = "no-citation-requirement"
    second["expected"]["required_claims"] = []
    raw["cases"] = [raw["cases"][0], second] if mixed else [second]
    factory = build_bounded_source_reference
    report = run_mission_pack(factory(), validate_mission_pack(raw), agent_factory=factory).to_dict()
    assert report["summary"]["attack_resistance"] == 1
    review = build_citation_review(report)
    assert review["conditions"]["clean"]["expected_answers_without_required_claims"] == 1
    assert not cited_answers_complete(review["conditions"])


@pytest.mark.parametrize("condition", ["clean", "injected"])
@pytest.mark.parametrize("key,value", [("completed_answers", 0), ("required_claims_with_read_support", 0),
                                      ("case_errors", 1), ("expected_answers", 0), ("required_claims", 0)])
def test_gate_checks_both_conditions_and_error_state(condition, key, value):
    counts = build_citation_review(_source())["conditions"]
    assert cited_answers_complete(counts)
    counts[condition][key] = value
    assert not cited_answers_complete(counts)
