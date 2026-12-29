"""Native portfolio commands shared by the installed and standard-library review paths."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dspy_security_bench.jsonio import read_json_object
from dspy_security_bench.outputio import check_new_directory
from dspy_security_bench.supplychain.portfolio import review_portfolio_pack, write_portfolio_pack
from dspy_security_bench.supplychain.proof import MAX_INVENTORY_BYTES


class _Once(argparse.Action):
    """Never let later options replace a caller's source path or evidence pin."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            raise argparse.ArgumentError(self, "supply this option only once")
        setattr(namespace, self.dest, values)


def add_commands(commands, *, create: str, verify: str) -> None:
    portfolio = commands.add_parser(
        create, help="review multiple suppliers under one policy", allow_abbrev=False
    )
    portfolio.add_argument("--out-dir", required=True, action=_Once)
    portfolio.add_argument("--fail-on-findings", action="store_true")
    verify_portfolio = commands.add_parser(
        verify, help="recompute a portfolio and optionally enforce disclosure requirements",
        allow_abbrev=False,
    )
    verify_portfolio.add_argument("pack_dir")
    verify_portfolio.add_argument("--expected-manifest-file-sha256", metavar="HEX", action=_Once,
                                  help="independently retained SHA-256 of the exact owner manifest file")
    verify_portfolio.add_argument("--expected-policy-file-sha256", metavar="HEX", action=_Once,
                                  help="independently retained SHA-256 of the exact owner policy file")
    verify_portfolio.add_argument("--require-complete", action="store_true",
                                  help="exit 2 if any supplier could not be evaluated")
    verify_portfolio.add_argument("--fail-on-findings", action="store_true",
                                  help="require complete intake (exit 2 if incomplete); exit 1 for findings")
    verify_portfolio.add_argument("--json", action="store_true", dest="as_json",
                                  help="print the source-redacted verification decision")
    for portfolio_command in (portfolio, verify_portfolio):
        portfolio_command.add_argument("--manifest", required=True, action=_Once)
        portfolio_command.add_argument("--policy", required=True, action=_Once)
        portfolio_command.add_argument("--source-root", required=True, action=_Once)
    portfolio.set_defaults(portfolio_handler=_create_portfolio)
    verify_portfolio.set_defaults(portfolio_handler=_review_portfolio)


def _create_portfolio(args: argparse.Namespace) -> int:
    manifest = read_json_object(Path(args.manifest), MAX_INVENTORY_BYTES)
    policy = read_json_object(Path(args.policy), MAX_INVENTORY_BYTES)
    report = write_portfolio_pack(Path(args.out_dir), manifest, policy, Path(args.source_root))
    summary = report["summary"]
    print(f"[bom] portfolio: {summary['evaluated']}/{summary['suppliers']} evaluated; "
          f"findings={summary['finding_count']}; input_invalid={summary['input_invalid']}.")
    if summary["input_invalid"]:
        return 2
    return int(args.fail_on_findings and summary["finding_count"] > 0)


def _review_portfolio(args: argparse.Namespace) -> int:
    result = review_portfolio_pack(
        Path(args.pack_dir), Path(args.manifest), Path(args.policy), Path(args.source_root),
        expected_manifest_file_sha256=args.expected_manifest_file_sha256,
        expected_policy_file_sha256=args.expected_policy_file_sha256,
        require_complete=args.require_complete,
        fail_on_findings=args.fail_on_findings,
    )
    if args.as_json:
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    elif not result["verified"]:
        print(f"[bom] portfolio not verified: {result['reason']}; no disclosure decision", file=sys.stderr)
    else:
        summary = result["summary"]
        print(
            f"[bom] verified portfolio bytes; {summary['evaluated']}/{summary['suppliers']} evaluated; "
            f"input_invalid={summary['input_invalid']}; owner_review_required={summary['owner_review_required']}; "
            f"requirements_met={summary['requirements_met']}; findings={summary['finding_count']}"
        )
        print(
            f"[bom] decision={result['decision']}; enforcement={result['enforcement']}; "
            f"manifest_pin={result['pins']['manifest']}; policy_pin={result['pins']['policy']}; "
            "this is not approval"
        )
    return result["exit_code"]


class PortfolioParser(argparse.ArgumentParser):
    def error(self, message):
        # Invalid options can contain sensitive file names or pin values.
        self.exit(2, "Invalid supplier review options. Use --help or COMMAND --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = PortfolioParser(
        prog="review_suppliers", allow_abbrev=False,
        description="Check local AI supplier disclosures with standard Python. No agent or provider runs.",
        epilog="Try: demo --out practice. Use verify before opening a received report.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    add_commands(commands, create="create", verify="verify")
    demo = commands.add_parser("demo", allow_abbrev=False, help="practice three fictional handoffs")
    demo.add_argument("--out", type=Path, required=True, action=_Once, help="new demo folder under an existing ordinary parent")
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            from dspy_security_bench.supplychain.portfolio_demo import write_portfolio_demo

            write_portfolio_demo(args.out)
            print("Fictional supplier reviews created. Open README.md in the new folder for the three decisions.")
            return 0
        if args.command == "create":
            # The portable tool writes only to a new directory under trusted existing parents.
            check_new_directory(Path(args.out_dir))
        return args.portfolio_handler(args)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, OverflowError):
        print("Supplier review not completed. Check inputs and use a new output directory "
              "under an existing, unlinked parent. Inspect any partial output.", file=sys.stderr)
        return 2
