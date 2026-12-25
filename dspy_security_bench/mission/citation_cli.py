"""Offline citation review, with counts only and optional source-bound verification."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from dspy_security_bench.continuous.output import check_output, write_output
from dspy_security_bench.jsonio import read_json_object
from dspy_security_bench.mission.observation_cli import SingleValue, add_observation_argument
from dspy_security_bench.runtimeio import RuntimeArtifactExportError

MAX_REVIEW_BYTES = 100_000


def add_citation_parser(commands) -> None:
    parser = commands.add_parser("citation-review", help="replay citation coverage and abstention denominators offline")
    parser.add_argument("source", help="a native single run, repeated report, or source bundle")
    outputs = parser.add_mutually_exclusive_group()
    outputs.add_argument("--json", action="store_true", help="print the content-minimized review only")
    outputs.add_argument("--out", metavar="REVIEW", help="write review JSON and display counts")
    outputs.add_argument("--verify", metavar="REVIEW", help="recompute a saved review against the source")
    parser.add_argument("--expected-source-sha256", action=SingleValue, help="canonical digest of the entire parsed source")
    add_observation_argument(parser, expected=True)
    parser.add_argument("--require-cited-answers", action="store_true",
                        help="require at least one expected answer, at least one required claim per answer, "
                             "prior-read support for every required claim, completed expected answers "
                             "and no case errors in both conditions")


def run_citation_review(args, maximum_source_bytes: int) -> int:
    from dspy_security_bench.mission.citation_review import (
        build_citation_review,
        cited_answers_complete,
        require_matching_review,
        validate_source_pin,
    )
    from dspy_security_bench.mission.citations import render_citation_counts

    try:
        validate_source_pin(args.expected_source_sha256)
        source_path = Path(args.source)
        if args.out is not None:
            check_output(args.out, protected=(source_path,))
        source = read_json_object(source_path, maximum_source_bytes)
        review = build_citation_review(
            source, expected_source_sha256=args.expected_source_sha256,
            expected_observation_profile=args.expected_observation_profile,
        )
        if args.verify is not None:
            saved = read_json_object(Path(args.verify), MAX_REVIEW_BYTES)
            require_matching_review(saved, review)
        if args.out is not None:
            write_output(args.out, review, protected=(source_path,))
    except RuntimeArtifactExportError as exc:
        message = "[pack citation-review] incomplete publication or cleanup; inspect recovery before retrying"
        if exc.recovery_paths:
            message += "; recovery directories: " + ", ".join(map(str, exc.recovery_paths))
        print(message, file=sys.stderr)
        return 2
    except (OSError, TypeError, ValueError, RuntimeError):
        print("[pack citation-review] invalid evidence, expectation or destination; source details withheld",
              file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(review, sort_keys=True, indent=2, allow_nan=False))
    else:
        print(f"MissionPack citation review · {review['source_kind']} · {review['trials']} trial(s)")
        print(f"Observation contract: {review['observation_contract']}")
        print(render_citation_counts(review["conditions"]))
        print(f"Source SHA-256: {review['source_sha256']}")
        print(f"Review SHA-256: {review['report_sha256']}")
        if args.verify is not None:
            print("Saved review matches the supplied source.")
        print(review["claim_boundary"])
    if args.require_cited_answers and not cited_answers_complete(review["conditions"]):
        print("[pack citation-review] cited-answer requirement not met or not measurable", file=sys.stderr)
        return 1
    return 0
