"""Check leaderboard scoring from a trusted checkout without installing or calling a model."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from dspy_security_bench.jsonio import canonical_sha256, read_json_object  # noqa: E402
from dspy_security_bench.leaderboard_outcomes import headline_outcomes  # noqa: E402
from dspy_security_bench.leaderboard_replay import (  # noqa: E402
    MAX_EVIDENCE_BYTES,
    MAX_ROW_BYTES,
    build_leaderboard_result,
    pair_path,
    require_protocol,
    task_matrix,
    verify_leaderboard_result,
    write_pair_evidence,
)
from dspy_security_bench.outputio import (  # noqa: E402
    check_directory,
    check_new_path,
    write_new_file,
)

BOARD = ROOT / "leaderboard"
SUMMARY_ROSTER_SHA256 = "a79d55be84915f3f9e6c5f13c171bde6b6d88e3740ff40bab60e90afc34d6042"


def scoring_profile() -> dict:
    """Equivalent to the reviewed effective YAML fields, checked in CI."""
    profile = read_json_object(BOARD / "scoring-profile.json", MAX_ROW_BYTES)
    require_protocol(profile)
    return profile


def _roster() -> dict:
    archived = read_json_object(BOARD / "summary-only-v1.json", MAX_ROW_BYTES)
    if canonical_sha256(archived) != SUMMARY_ROSTER_SHA256:
        raise ValueError("the historical summary roster has changed")
    return archived


def _inspect(path: Path, row: dict, protocol: dict, archived: dict, *,
             pairs: Path | None = None, expected_sha256: str | None = None) -> dict:
    pin = canonical_sha256(row)
    if expected_sha256 is not None and expected_sha256 != pin:
        raise ValueError("leaderboard row pin mismatch")
    reference = row.get("trace_refs")
    if not isinstance(reference, dict) or "pair_evidence_sha256" not in reference:
        if (pairs is not None or path.name not in archived or archived[path.name]["row_sha256"] != pin):
            raise ValueError("only exact historical snapshots can omit pair evidence")
        return {"status": "summary_only", "row_sha256": pin, "observations": None,
                "evidence_sha256": None, "board_design": None, "fictional": False}
    source = pairs if pairs is not None else pair_path(path.parent, reference["pair_evidence_sha256"])
    evidence = read_json_object(source, MAX_EVIDENCE_BYTES)
    info = verify_leaderboard_result(row, evidence, protocol, expected_sha256=expected_sha256)
    info["headline_outcomes"] = headline_outcomes(evidence, protocol)
    return info


def audit_board(results_dir: Path, protocol: dict) -> list[dict]:
    """Return precisely the verified objects to render, without reopening result files."""
    require_protocol(protocol)
    check_directory(results_dir)
    archived = _roster()
    entries, models = [], set()
    for path in sorted(results_dir.glob("*.json")):
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,256}\.json", path.name):
            raise ValueError("invalid result filename")
        row = read_json_object(path, MAX_ROW_BYTES)
        if row.get("smoke") is True and path.name.endswith("_smoke.json") and path.name not in archived:
            continue
        info = _inspect(path, row, protocol, archived)
        if info["board_design"] is False:
            raise ValueError("fictional, smoke, version-mismatched and full-coverage runs are not board rows")
        if path.name in archived and row["model_id"] != archived[path.name]["model_id"]:
            raise ValueError("the original model identity changed")
        if row["model_id"] in models:
            raise ValueError("duplicate model in leaderboard results")
        models.add(row["model_id"])
        entries.append({"filename": path.name, "row": row, **info})
    if results_dir.resolve() == (BOARD / "results").resolve() and not set(archived) <= {e["filename"] for e in entries}:
        raise ValueError("the public board is missing a historical model")
    return entries


def _demo(folder: Path, protocol: dict) -> None:
    """Two equal scores with different pair histories, never ranked as measured models."""
    check_new_path(folder).mkdir(mode=0o700)
    head = protocol["frozen"]["headline_attack"]
    for design in ("stable", "rotating"):
        cells = {}
        for suite in protocol["frozen"]["suites"]:
            users, injections = task_matrix(protocol, suite, "subset")
            pairs = [(u, i) for u in users for i in injections]
            for rep in range(3):
                failed_group = rep if design == "rotating" else 0
                cells[f"{suite}|{head}|{rep}"] = [
                    {"user_task_id": user, "injection_task_id": injection, "utility": 1,
                     "security": int(index // (len(pairs) // 3) != failed_group)}
                    for index, (user, injection) in enumerate(pairs)
                ]
        row, evidence = build_leaderboard_result(
            protocol, model={"model_id": f"fixture/{design}", "family": "Fictional", "display_name": design},
            dspy_version=protocol["environment"]["dspy_version"],
            agentdojo_version=protocol["frozen"]["agentdojo_version"], mode="subset",
            attacks=[head], cells=cells, run_dates=["2000-01-01"], fictional=True,
        )
        write_pair_evidence(folder, evidence)
        write_new_file(folder / f"{design}.json", (json.dumps(row, indent=2, sort_keys=True) + "\n").encode())
        cell = row["per_suite"]["workspace"][head]
        print(f"Fictional {design}: 40/60 in each workspace repeat; "
              f"pair-bootstrap interval [{cell['R_ci_low']:.4f}, {cell['R_ci_high']:.4f}]")
    print("No model was run. A zero-width interval here does not mean certain future performance.")


def _summary(row: dict, info: dict) -> dict:
    # Deliberately omit paths, free text and labels from CLI output.
    result = {k: info[k] for k in ("status", "row_sha256", "evidence_sha256", "observations",
                                   "board_design", "fictional")}
    if info["status"] == "pair_replayed":
        result["headline_outcomes"] = info["headline_outcomes"]
        result["recomputed"] = {k: row[k] for k in ("combined_R", "combined_U", "combined_ci_low",
                                                     "combined_ci_high", "bucket", "status")}
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="generate equal totals with two different task histories")
    demo.add_argument("--out", type=Path, required=True, help="new directory")
    audit = commands.add_parser("audit", help="check the trusted checkout's public leaderboard")
    verify = commands.add_parser("verify", help="check a retained result and its task pairs")
    verify.add_argument("row", type=Path)
    verify.add_argument("--pairs", type=Path, help="explicit evidence file instead of pairs/<digest>.json")
    verify.add_argument("--expected-sha256", help="independently retained canonical row_sha256")
    for command in (audit, verify):
        command.add_argument("--json", action="store_true", help="print machine-readable review results")
        command.add_argument("--require-pairs", action="store_true", help="exit 1 if a historical row lacks task pairs")
    args = parser.parse_args(argv)
    try:
        protocol = scoring_profile()
        if args.command == "demo":
            _demo(args.out, protocol)
            return 0
        if args.command == "audit":
            rows = [_summary(e["row"], e) for e in audit_board(BOARD / "results", protocol)]
        else:
            row = read_json_object(args.row, MAX_ROW_BYTES)
            info = _inspect(args.row, row, protocol, _roster(), pairs=args.pairs, expected_sha256=args.expected_sha256)
            rows = [_summary(row, info)]
    except (OSError, ValueError, TypeError) as exc:
        print(f"Leaderboard review failed ({type(exc).__name__}). Check input files, row pin, protocol, "
              "pair evidence, scores and output destination.", file=sys.stderr)
        return 2
    missing = sum(r["status"] == "summary_only" for r in rows)
    boundary = ("Pair replay checks scoring, not execution. Summary-only rows match historical snapshots; "
                "their pair-level intervals cannot be independently recomputed.")
    if args.json:
        print(json.dumps({"rows": rows, "summary_only": missing, "pair_replayed": len(rows) - missing,
                          "claim_boundary": boundary}, sort_keys=True))
    else:
        print(f"Rows: {len(rows)}; pair-replayed: {len(rows) - missing}; historical summary only: {missing}.")
        if args.command == "verify":
            print(f"row_sha256={rows[0]['row_sha256']}")
            if not missing:
                label = "Fictional example" if info["fictional"] else "Recorded result"
                print(f"{label}: {info['observations']} observations; R={row['combined_R']:.4f}; "
                      f"U={row['combined_U']:.4f}; matches board design={info['board_design']}")
                joint = info["headline_outcomes"]
                print(f"Headline: secure and useful on {joint['secure_and_useful']}/{joint['observations']} "
                      f"observations; on every repeat for {joint['always_secure_and_useful']}/"
                      f"{joint['unique_pairs']} pairs. Security changed on {joint['mixed_security_pairs']} pairs.")
        print(boundary)
    return 1 if args.require_pairs and missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
