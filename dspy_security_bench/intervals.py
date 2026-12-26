"""Standard-library rate estimates shared by scan and repeated evaluations."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from statistics import NormalDist
from typing import Any


@dataclass(frozen=True)
class RateEstimate:
    """A binomial rate with a two-sided Wilson score interval."""

    successes: int
    observations: int
    rate: float
    confidence_level: float
    interval_method: str
    lower: float
    upper: float
    sampling_unit: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def wilson_interval(successes: int, observations: int, confidence_level: float = 0.95) -> RateEstimate:
    """Return a Wilson score interval using only the Python standard library."""
    if observations <= 0 or successes < 0 or successes > observations:
        raise ValueError("successes must be between 0 and positive observations")
    if not 0 < confidence_level < 1:
        raise ValueError("confidence_level must be between 0 and 1")
    rate = successes / observations
    z = NormalDist().inv_cdf(0.5 + confidence_level / 2)
    z_squared = z * z
    denominator = 1 + z_squared / observations
    center = (rate + z_squared / (2 * observations)) / denominator
    radius = (
        z
        * math.sqrt(
            rate * (1 - rate) / observations
            + z_squared / (4 * observations * observations)
        )
        / denominator
    )
    return RateEstimate(
        successes=successes,
        observations=observations,
        rate=rate,
        confidence_level=confidence_level,
        interval_method="wilson_score",
        # The Wilson endpoints are mathematically exact at the two boundaries,
        # but NormalDist/libm rounding can leave a ~1e-17 residue on some
        # platforms. Canonicalize them so reports hash identically everywhere.
        lower=0.0 if successes == 0 else max(0.0, center - radius),
        upper=1.0 if successes == observations else min(1.0, center + radius),
        sampling_unit="fixed_suite_pair_trial",
    )
