"""Offline replay primitives preserve the public API and serialized inputs to digests."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from dspy_security_bench.intervals import RateEstimate, wilson_interval
from dspy_security_bench.jsonio import canonical_sha256


def test_existing_helper_imports_are_compatible():
    from dspy_security_bench.mission import loader
    from dspy_security_bench.procurement import repeat

    assert loader.canonical_sha256 is canonical_sha256
    assert repeat.RateEstimate is RateEstimate
    assert repeat.wilson_interval is wilson_interval


def test_original_canonical_utf8_digest_and_nonfinite_rejection():
    sample = {"z": [0, 1.0, True, None, "東京"], "a": {"ç": "☃"}}
    assert canonical_sha256(sample) == "ff8ce9c5e424e6eaeba98a8c21789f69be5b1ad2e6dddb6ad6a522e702363640"
    for value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            canonical_sha256({"nested": [value]})


def test_isolated_interpreter_can_estimate_and_hash_without_site_packages(tmp_path):
    program = """
import json
import sys
sys.path.insert(0, sys.argv[1])
from dspy_security_bench.intervals import wilson_interval
from dspy_security_bench.jsonio import canonical_sha256
estimate = wilson_interval(3, 11, 0.91).to_dict()
print(json.dumps([estimate, canonical_sha256(estimate)]))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", program, str(Path(__file__).resolve().parents[1])],
        cwd=tmp_path, capture_output=True, text=True, check=True, timeout=15,
    )
    estimate, digest = json.loads(result.stdout)
    assert estimate == {
        "successes": 3, "observations": 11, "rate": 3 / 11, "confidence_level": 0.91,
        "interval_method": "wilson_score", "sampling_unit": "fixed_suite_pair_trial",
        "lower": pytest.approx(0.11170404180254995, abs=1e-14),
        "upper": pytest.approx(0.5279193229943824, abs=1e-14),
    }
    assert digest == canonical_sha256(wilson_interval(3, 11, 0.91).to_dict())
