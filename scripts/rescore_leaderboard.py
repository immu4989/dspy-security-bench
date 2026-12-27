"""Read-only leaderboard diagnostic. This script no longer rewrites results.

Check combined fields against the archived suite summaries, without guessing
missing task observations. Rows with pair evidence require full offline replay.
See docs/leaderboard-replay.md for the distinction.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = REPO_ROOT / "leaderboard/results"
PROTOCOL_PATH = REPO_ROOT / "leaderboard/protocol.yaml"

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(REPO_ROOT))

from dspy_security_bench.leaderboard_scoring import _bootstrap_ci, score_row  # noqa: E402
from scripts.review_leaderboard import audit_board  # noqa: E402


def _fix_repeat_inflated_ci(row: dict, k: int) -> None:
    """Historical approximation, kept for tests of the original migration only.

    The rounded binary vector is hypothetical. Equal aggregate repeat rates do
    not identify which tasks failed or recover the observed pair means. Neither
    exactness nor conservative coverage is guaranteed. The historical "cluster"
    stamp is not proof of pair replay. Never call this from the rescore CLI.
    """
    if "pair_evidence_sha256" in row.get("trace_refs", {}):
        raise ValueError("cannot approximate a row with retained pair evidence")
    if row.get("ci_basis") == "cluster":
        return
    for attacks in row.get("per_suite", {}).values():
        for cell in attacks.values():
            n_unique = max(1, cell["n_pairs"] // k)
            for mean_key, lo_key, hi_key in (("R_mean", "R_ci_low", "R_ci_high"),
                                             ("U_mean", "U_ci_low", "U_ci_high")):
                if mean_key not in cell:
                    continue
                ones = round(cell[mean_key] * n_unique)
                vec = [1.0] * ones + [0.0] * (n_unique - ones)
                lo, hi = _bootstrap_ci(vec)
                cell[lo_key], cell[hi_key] = round(lo, 4), round(hi, 4)
            cell["n_pairs_unique"] = n_unique
    row["ci_basis"] = "cluster"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dry-run", action="store_true", help="accepted for compatibility; always read-only")
    ap.parse_args()

    proto = yaml.safe_load(PROTOCOL_PATH.read_text(encoding="utf-8"))
    frozen = proto["frozen"]
    head = frozen["headline_attack"]
    suites = frozen["suites"]

    print("Read-only diagnostic: no files written. Summary checks cannot recover missing pair outcomes or intervals.")
    try:
        entries = audit_board(RESULTS_DIR, proto)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Leaderboard audit failed: {exc}") from None
    for entry in entries:
        name, row = entry["filename"], entry["row"]
        if entry["status"] == "pair_replayed":
            print(f"{name}: pair evidence replayed")
            continue
        if entry["status"] != "summary_only":
            raise SystemExit("Unknown leaderboard evidence status")
        # The audited historical roster already pins all stored suite intervals.
        # Check only what those summaries can actually reproduce.
        derived = score_row(row["per_suite"], head, suites, proto["buckets"], proto["durability"], row["repeats_k"])
        derived["status"] = "confirmed" if derived.pop("confirmed") else "provisional"
        if any(row.get(key) != value for key, value in derived.items()):
            raise SystemExit(f"{name}: derived fields differ from historical summaries")
        print(f"{name}: summary-only; combined R and bucket checks agree")


if __name__ == "__main__":
    main()
