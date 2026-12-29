"""A self-contained, synthetic exercise for offline portfolio reviewers."""

from __future__ import annotations

import json
from pathlib import Path

from dspy_security_bench.outputio import check_new_directory, write_new_file
from dspy_security_bench.supplychain.aibom_policy import POLICY_TYPE, POLICY_VERSION
from dspy_security_bench.supplychain.portfolio import (
    MANIFEST_TYPE,
    review_portfolio_pack,
    write_portfolio_pack,
)
from dspy_security_bench.supplychain.spdxai import SPDX_CONTEXT

_POLICY = {
    "schema_version": 1,
    "policy_type": POLICY_TYPE,
    "policy_version": POLICY_VERSION,
    "policy_id": "synthetic-disclosures",
    "owner": "Fictional procurement team",
    "cyclonedx": {
        "required_model_fields": ["modelParameters.task", "modelParameters.datasets"],
        "required_dataset_fields": ["classification"],
        "require_resolved_dataset_references": True,
    },
    "spdx": {
        "required_ai_fields": ["ai_limitation"],
        "required_dataset_fields": ["dataset_intendedUse"],
        "require_resolved_ai_relationships": True,
        "require_exactly_one_license_relationship_each": False,
    },
}
_MANIFEST = {
    "schema_version": 1,
    "manifest_type": MANIFEST_TYPE,
    "suppliers": [
        {
            "supplier_id": "fictional-control",
            "cyclonedx_source": "control-cyclonedx.json",
            "spdx_source": "control-spdx.json",
        },
        {
            "supplier_id": "fictional-candidate",
            "cyclonedx_source": "cyclonedx.json",
            "spdx_source": "spdx.json",
        },
    ],
}
# Decision, number evaluated, number of findings, strict exit code.
_CASES = {
    "findings": ("owner_review_required", 2, 1, 1),
    "incomplete": ("input_invalid", 1, 0, 2),
    "satisfied": ("requirements_met", 2, 0, 0),
}


def _cyclonedx(label: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [
            {
                "type": "machine-learning-model",
                "bom-ref": f"urn:example:{label}:model",
                "name": "Fictional classifier",
                "modelCard": {
                    "modelParameters": {
                        "task": "Classify synthetic requests",
                        "datasets": [{"type": "dataset", "classification": "synthetic"}],
                    }
                },
            }
        ],
    }


def _spdx(label: str, case: str) -> dict:
    model_id, data_id = f"urn:example:{label}:model", f"urn:example:{label}:data"
    graph = [
        {
            "type": "dataset_DatasetPackage",
            "spdxId": data_id,
            "dataset_intendedUse": "Synthetic training exercise only",
        }
    ]
    if case != "incomplete":
        model = {"type": "ai_AIPackage", "spdxId": model_id}
        if case == "satisfied":
            model["ai_limitation"] = "Fictional example; not suitable for deployment"
        graph.extend(
            [
                model,
                {
                    "type": "Relationship",
                    "relationshipType": "trainedOn",
                    "from": model_id,
                    "to": [data_id],
                },
            ]
        )
    return {"@context": SPDX_CONTEXT, "@graph": graph}


def _write_json(path: Path, value: dict) -> None:
    write_new_file(path, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8"))


def _readme() -> str:
    commands = "\n".join(
        f"python -I -S /trusted/reviewer.pyz verify packs/{case} "
        f"--manifest inputs/{case}/manifest.json --policy inputs/policy.json "
        f"--source-root inputs/{case} --fail-on-findings --json"
        for case in _CASES
    )
    return f"""# Synthetic supplier portfolio review

These are fictional disclosure examples, not results for real suppliers. The
same two suppliers and policy apply throughout. Only the candidate's `spdx.json`
changes. Run each command separately from this directory with a trusted reviewer.
Nonzero exits are deliberate. No network or installed packages are needed.

```sh
{commands}
```

| Case | Evaluated | Findings | Decision | Strict exit |
| --- | --- | --- | --- | --- |
| [Findings](packs/findings/review.html) | 2/2 | 1 | `owner_review_required` | 1 |
| [Incomplete](packs/incomplete/review.html) | 1/2 | 0 | `input_invalid` | 2 |
| [Satisfied](packs/satisfied/review.html) | 2/2 | 0 | `requirements_met` | 0 |

Look for `"verified": true` in all three results. It means the pack recomputed,
not that the requirements were met. In the first case, ask the candidate for
the missing `ai_limitation`. In the second, the SPDX graph contains only a
dataset and no AI package. Request a corrected submission: zero findings cover
only the control supplier. In the third, both submissions contain the requested
fields. This does not establish their truth, authenticate a supplier, or grant
procurement approval.

These commands do not pin the inputs. For real reviews, retain the original
sources separately. Obtain the reviewer and the SHA-256 pins for the exact
manifest and policy file bytes through an independent trusted channel. Use
`--expected-manifest-file-sha256` and `--expected-policy-file-sha256`.
Digests supplied with an untrusted pack cannot establish that trust.
"""


def write_portfolio_demo(destination: Path) -> None:
    """Create and strictly replay three packs under a stable, owner-controlled parent."""
    root = check_new_directory(destination)
    root.mkdir(mode=0o700)
    inputs, packs = root / "inputs", root / "packs"
    inputs.mkdir(mode=0o700)
    packs.mkdir(mode=0o700)
    policy = inputs / "policy.json"
    _write_json(policy, _POLICY)
    for case, (decision, evaluated, findings, code) in _CASES.items():
        sources, pack = inputs / case, packs / case
        sources.mkdir(mode=0o700)
        manifest = sources / "manifest.json"
        _write_json(manifest, _MANIFEST)
        _write_json(sources / "control-cyclonedx.json", _cyclonedx("control"))
        _write_json(sources / "control-spdx.json", _spdx("control", "satisfied"))
        _write_json(sources / "cyclonedx.json", _cyclonedx("candidate"))
        _write_json(sources / "spdx.json", _spdx("candidate", case))
        write_portfolio_pack(pack, _MANIFEST, _POLICY, sources)
        review = review_portfolio_pack(pack, manifest, policy, sources, fail_on_findings=True)
        summary = review["summary"]
        if (
            not review["verified"]
            or review["decision"] != decision
            or review["exit_code"] != code
            or summary["suppliers"] != 2
            or summary["evaluated"] != evaluated
            or summary["finding_count"] != findings
            or summary["complete"] != (evaluated == 2)
        ):
            raise ValueError("unexpected synthetic portfolio review outcome")
    write_new_file(root / "README.md", _readme().encode("utf-8"))
