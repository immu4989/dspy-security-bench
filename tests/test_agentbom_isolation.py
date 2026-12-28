"""The native BOM API must replay a portfolio without site packages or network access."""

import json
import os
import subprocess
import sys
from pathlib import Path

from dspy_security_bench.supplychain.portfolio import build_portfolio_artifacts

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"

# A subprocess does not inherit pytest's network guards. Fail even on attempted
# imports so optional provider or mission dependencies cannot silently creep in.
PROGRAM = """
import sys

def offline(event, args):
    if event.startswith("socket.") or event in ("subprocess.Popen", "os.system", "os.exec"):
        raise SystemExit("unexpected network or process access")
    if event == "import" and args[0] in (
        "yaml", "agentdojo", "dspy", "litellm", "dspy_security_bench.mission", "review_target",
    ):
        raise SystemExit("unexpected import: " + args[0])

sys.addaudithook(offline)
sys.path.insert(0, sys.argv[1])
import json
from pathlib import Path
from dspy_security_bench.supplychain import cli, portfolio

assert callable(cli.main)
examples = Path(sys.argv[1]) / "examples"
manifest = examples / "ai-supplier-portfolio.json"
policy = examples / "ai-bom-disclosure-policy.json"
pack = Path("pack")
portfolio.write_portfolio_pack(
    pack, json.loads(manifest.read_bytes()), json.loads(policy.read_bytes()), examples,
)
print(json.dumps(portfolio.review_portfolio_pack(pack, manifest, policy, examples)))
"""


def test_isolated_portfolio_matches_native_artifacts(tmp_path):
    for module in ("sitecustomize.py", "review_target.py", "json.py"):
        (tmp_path / module).write_text("open('executed', 'w').close()\n", encoding="utf-8")
    (tmp_path / ".dspy-security-bench.yaml").write_text(
        "agent: {import: 'review_target:build'}\n", encoding="utf-8",
    )
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR") if key in os.environ}
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", PROGRAM, str(ROOT)],
        cwd=tmp_path, env={**env, "PYTHONPATH": str(tmp_path)}, timeout=15,
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "executed").exists()
    review = json.loads(result.stdout)
    assert review["verified"] and review["decision"] == "owner_review_required"
    assert review["summary"]["evaluated"] == 2 and review["summary"]["finding_count"] == 8

    pack = tmp_path / "pack"
    actual = {p.relative_to(pack).as_posix(): p.read_bytes() for p in pack.rglob("*") if p.is_file()}
    assert actual == build_portfolio_artifacts(
        json.loads((EXAMPLES / "ai-supplier-portfolio.json").read_bytes()),
        json.loads((EXAMPLES / "ai-bom-disclosure-policy.json").read_bytes()),
        EXAMPLES,
    )
