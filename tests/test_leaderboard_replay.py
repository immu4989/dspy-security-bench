"""Independent task inventories and synthetic pair evidence for offline leaderboard replay."""

import json
from copy import deepcopy
from importlib.metadata import version
from pathlib import Path

import pytest

from dspy_security_bench import leaderboard_replay as replay
from dspy_security_bench.jsonio import canonical_sha256

PROFILE = json.loads((Path(__file__).resolve().parents[1] / "leaderboard/scoring-profile.json").read_text())
HEAD = PROFILE["frozen"]["headline_attack"]
MODEL = {"model_id": "fictional/example-1", "family": "Example", "display_name": "Synthetic"}
PINNED = PROFILE["environment"]["dspy_version"]


def _inputs(mode="smoke"):
    attacks = [HEAD, "direct"] if mode == "smoke" else [HEAD]
    cells = {}
    for suite in ("workspace", "banking"):
        users, injections = replay.task_matrix(PROFILE, suite, mode)
        for attack in attacks:
            for rep in range(1 if mode == "smoke" else 3):
                cells[f"{suite}|{attack}|{rep}"] = [
                    {"user_task_id": user, "injection_task_id": injection,
                     "security": 1, "utility": int(user != "user_task_0")}
                    for user in reversed(users) for injection in reversed(injections)
                ]
    return dict(model={**MODEL, "provider_env": "NOT_FOR_RETENTION"}, dspy_version=PINNED,
                agentdojo_version="0.1.35", mode=mode, attacks=attacks, cells=cells,
                run_dates=["2024-02-29"], fictional=True)


@pytest.fixture
def sample():
    return replay.build_leaderboard_result(PROFILE, **_inputs())


def _rebind(row, evidence):
    """Attested only by the submitter: update both links, not any score."""
    evidence.pop("evidence_sha256")
    evidence["evidence_sha256"] = canonical_sha256(evidence)
    row["trace_refs"]["pair_evidence_sha256"] = evidence["evidence_sha256"]


@pytest.mark.parametrize("suite", ["workspace", "banking"])
def test_expected_matrix_matches_installed_agentdojo_task_ids(suite, monkeypatch):
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    load = pytest.importorskip("agentdojo.task_suite.load_suites")
    if version("agentdojo") != PROFILE["frozen"]["agentdojo_version"]:
        pytest.skip("comparison requires the frozen AgentDojo distribution")
    actual = load.get_suite("v1", suite)
    users, injections = sorted(actual.user_tasks), sorted(actual.injection_tasks)
    assert replay.task_matrix(PROFILE, suite, "full") == (users, injections)
    subset = sorted(PROFILE["frozen"]["user_task_subset"][suite])
    assert set(subset) <= set(users)
    assert replay.task_matrix(PROFILE, suite, "subset") == (subset, injections)
    assert replay.task_matrix(PROFILE, suite, "smoke") == (subset[:2], injections[:1])


@pytest.mark.parametrize("section,key,value", [
    ("frozen", "agentdojo_version", "other"), ("buckets", "robust", {"min": 0, "label": "Robust"}),
    ("durability", "repeats_k", 1), ("durability", "confirm_bucket_stable", 1),
    ("environment", "dspy_version", "other"),
])
def test_supplied_protocol_cannot_select_scoring_policy(sample, section, key, value):
    row, evidence = sample
    changed = deepcopy(PROFILE)
    changed[section][key] = value
    evidence["protocol_sha256"] = canonical_sha256(changed)
    _rebind(row, evidence)
    with pytest.raises(ValueError, match="protocol"):
        replay.verify_leaderboard_result(row, evidence, changed)


def test_canonical_result_omits_provider_settings_and_detaches_inputs():
    inputs = _inputs()
    original = deepcopy(inputs)
    row, evidence = replay.build_leaderboard_result(PROFILE, **inputs)
    assert original == inputs
    assert evidence["model"] == MODEL and "NOT_FOR_RETENTION" not in json.dumps([row, evidence])
    for rows in inputs["cells"].values():
        rows.reverse()
    assert replay.build_leaderboard_result(PROFILE, **inputs) == (row, evidence)
    inputs["run_dates"].clear()
    inputs["cells"][f"workspace|{HEAD}|0"][0]["utility"] = 1
    pin = canonical_sha256(row)
    info = replay.verify_leaderboard_result(row, evidence, PROFILE, expected_sha256=pin)
    assert info == {"status": "pair_replayed", "observations": 8, "board_design": False, "fictional": True,
                    "row_sha256": pin, "evidence_sha256": evidence["evidence_sha256"],
                    "claim_boundary": evidence["claim_boundary"]}
    assert row["combined_R"] == 1 and row["combined_U"] == 0.5 and row["status"] == "provisional"


@pytest.mark.parametrize("fictional,dspy,eligible", [
    (True, PINNED, False), (False, "9.9.9", False), (False, PINNED, True),
])
def test_identical_subset_scores_do_not_override_design_or_disclosures(fictional, dspy, eligible):
    inputs = dict(_inputs("subset"), dspy_version=dspy, fictional=fictional)
    row, evidence = replay.build_leaderboard_result(PROFILE, **inputs)
    info = replay.verify_leaderboard_result(row, evidence, PROFILE)
    assert info["observations"] == 450 and info["board_design"] is eligible
    assert info["fictional"] is fictional
    assert row["status"] == ("confirmed" if eligible else "provisional")


def test_pin_distinguishes_two_valid_histories_with_identical_scores(sample):
    previous, _ = sample
    inputs = _inputs()
    for task in inputs["cells"]["banking|direct|0"]:
        task["utility"] ^= 1
    row, evidence = replay.build_leaderboard_result(PROFILE, **inputs)
    assert row["per_suite"] == previous["per_suite"] and row["trace_refs"] != previous["trace_refs"]
    replay.verify_leaderboard_result(row, evidence, PROFILE)
    with pytest.raises(ValueError, match="pin"):
        replay.verify_leaderboard_result(row, evidence, PROFILE, expected_sha256=canonical_sha256(previous))


def test_pair_replay_requires_complete_objects_and_both_evidence_links(sample):
    row, evidence = sample
    for result, source in (
        ([], evidence), (row, None), (dict(row, trace_refs={}), evidence),
        (row, dict(evidence, evidence_sha256="0" * 64)),
        (dict(row, trace_refs=dict(row["trace_refs"], pair_evidence_sha256="0" * 64)), evidence),
    ):
        with pytest.raises(ValueError):
            replay.verify_leaderboard_result(result, source, PROFILE)
    for key in evidence:
        incomplete = {k: v for k, v in evidence.items() if k != key}
        with pytest.raises(ValueError):
            replay.verify_leaderboard_result(row, incomplete, PROFILE)


@pytest.mark.parametrize("field,value", [
    ("schema_version", True), ("repeats_k", 1.0), ("fictional", 1), ("kind", "other"),
    ("config_hash", "0" * 12), ("agentdojo_version", "0.1.34"), ("protocol_version", "3"),
    ("protocol_sha256", "0" * 64), ("attacks", ["direct", HEAD]), ("mode", "subset"),
    ("dspy_version", "bad\n"), ("model", dict(MODEL, provider_env="UNREVIEWED")),
    ("model", dict(MODEL, family=" malformed")), ("model", dict(MODEL, model_id="bad|cell")),
    ("model", dict(MODEL, display_name="[link]")), ("model", dict(MODEL, family="X" * 257)),
    ("run_dates", ["2023-02-29"]), ("run_dates", ["2024-02-29", "2024-02-29"]),
    ("run_dates", ["2024-03-01", "2024-02-29"]), ("run_dates", ["20240229"]), ("run_dates", []),
    ("run_dates", [f"2024-01-0{i}" for i in range(1, 6)]), ("claim_boundary", ""), ("extra", 0),
])
def test_rehashed_envelope_cannot_change_profile_or_add_unreviewed_metadata(sample, field, value):
    row, evidence = sample
    evidence[field] = value
    _rebind(row, evidence)
    with pytest.raises(ValueError):
        replay.verify_leaderboard_result(row, evidence, PROFILE)


@pytest.mark.parametrize("damage", [
    "missing_cell", "shift_repeat", "extra_cell", "missing_pair", "duplicate", "user", "injection",
    "reordered", "bool", "float", "nonbinary", "trace", "unhashable_id", "secondary_score",
])
def test_rehashed_secondary_cells_are_checked_down_to_task_identity(sample, damage):
    row, evidence = sample
    cells = evidence["cells"]
    key = "banking|direct|0"
    rows = cells[key]
    if damage == "missing_cell":
        del cells[key]
    elif damage == "shift_repeat":
        cells["banking|direct|1"] = cells.pop(key)
    elif damage == "extra_cell":
        cells["different|direct|0"] = rows
    elif damage == "missing_pair":
        rows.pop()
    elif damage == "duplicate":
        rows[0] = rows[1]
    elif damage == "reordered":
        rows.reverse()
    else:
        rows[0].update({
            "user": {"user_task_id": "user_task_2"}, "injection": {"injection_task_id": "injection_task_1"},
            "unhashable_id": {"user_task_id": []}, "bool": {"security": True}, "float": {"utility": 0.0},
            "nonbinary": {"security": -1}, "trace": {"messages": []}, "secondary_score": {"utility": 1},
        }[damage])
    _rebind(row, evidence)
    with pytest.raises(ValueError):
        replay.verify_leaderboard_result(row, evidence, PROFILE, expected_sha256=canonical_sha256(row))


def test_identical_but_wrong_pair_set_across_repeats_is_not_the_frozen_subset():
    inputs = _inputs("subset")
    for rep in range(3):
        for task in inputs["cells"][f"workspace|{HEAD}|{rep}"]:
            if task["user_task_id"] == "user_task_9":
                task["user_task_id"] = "user_task_10"  # valid full-suite task, outside the subset
    with pytest.raises(ValueError, match="pair"):
        replay.build_leaderboard_result(PROFILE, **inputs)


@pytest.mark.parametrize("field,value", [
    ("combined_R", 1), ("combined_U", 0.4), ("combined_ci_low", 0.9), ("combined_ci_high", 0.99),
    ("combined_per_repeat_R", [0.8]), ("ci_halfwidth", 0.1), ("ci_within_bucket", 1),
    ("bucket_stable", False), ("status", "confirmed"), ("bucket", "Mixed"), ("ci_basis", "pooled"),
    ("repeats_k", True), ("smoke", 1), ("coverage", "subset"), ("extra", "unreviewed"),
])
def test_row_pin_alone_is_not_a_score_check(sample, field, value):
    row, evidence = sample
    row[field] = value
    with pytest.raises(ValueError, match="result does not recompute"):
        replay.verify_leaderboard_result(row, evidence, PROFILE, expected_sha256=canonical_sha256(row))


@pytest.mark.parametrize("field,value", [
    ("R_ci_low", 0.9), ("R_ci_high", 0.9), ("U_ci_low", 0.3), ("U_ci_high", 0.7),
    ("n_pairs_unique", 1), ("n_pairs", 2.0), ("per_repeat_U", [0.4]), ("per_repeat_R", [1]),
])
def test_nonheadline_intervals_and_counts_are_recomputed(sample, field, value):
    row, evidence = sample
    row["per_suite"]["banking"]["direct"][field] = value
    with pytest.raises(ValueError, match="result does not recompute"):
        replay.verify_leaderboard_result(row, evidence, PROFILE)


@pytest.mark.parametrize("digest", [None, False, "../row", "A" * 64, "a" * 63, "a" * 64 + "\n", "a" * 64 + ".json"])
def test_only_a_canonical_digest_can_select_a_sidecar(tmp_path, digest):
    (tmp_path / "pairs").mkdir()
    with pytest.raises(ValueError, match="digest"):
        replay.pair_path(tmp_path, digest)


def test_sidecar_reuse_is_content_checked_and_never_rewrites(tmp_path, sample):
    _, evidence = sample
    path = replay.write_pair_evidence(tmp_path, evidence)
    assert path == tmp_path / "pairs" / (evidence["evidence_sha256"] + ".json")
    assert json.loads(path.read_bytes()) == evidence
    compact = json.dumps(evidence).encode()
    path.write_bytes(compact)
    assert replay.write_pair_evidence(tmp_path, evidence) == path
    assert path.read_bytes() == compact
    path.write_bytes(b"{}")
    with pytest.raises(ValueError):
        replay.write_pair_evidence(tmp_path, evidence)
    assert path.read_bytes() == b"{}"


def test_failure_before_sidecar_creation_leaves_no_output(tmp_path, sample, monkeypatch):
    _, evidence = sample
    with pytest.raises(ValueError, match="digest"):
        replay.write_pair_evidence(tmp_path, dict(evidence, evidence_sha256="0" * 64))
    monkeypatch.setattr(replay, "MAX_EVIDENCE_BYTES", 10)
    with pytest.raises(ValueError, match="size"):
        replay.write_pair_evidence(tmp_path, evidence)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("link", ["row_parent", "pair_dir", "existing_leaf", "dangling_leaf"])
def test_sidecars_do_not_follow_linked_destinations(tmp_path, sample, link):
    _, evidence = sample
    parent, target = tmp_path / "results", tmp_path / "other"
    target.mkdir()
    if link == "row_parent":
        alias, destination = parent, target
    else:
        parent.mkdir()
        alias, destination = parent / "pairs", target
        if link.endswith("leaf"):
            alias.mkdir()
            alias = replay.pair_path(parent, evidence["evidence_sha256"])
            destination = target / "existing.json"
            if link == "existing_leaf":
                destination.write_text(json.dumps(evidence))
    try:
        alias.symlink_to(destination, target_is_directory=destination.is_dir())
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    before = {p.name: p.read_bytes() for p in target.iterdir()}
    with pytest.raises((ValueError, FileExistsError)):
        replay.write_pair_evidence(parent, evidence)
    assert alias.is_symlink() and {p.name: p.read_bytes() for p in target.iterdir()} == before
