"""Statistics used by the report. Small, dependency-light and tested against known values.

- wilson            Wilson score 95% interval for a proportion
- mcnemar_exact     exact two-sided McNemar test (binomial on the discordant pairs)
- holm              Holm-Bonferroni adjusted p-values (step-down, monotone)
- paired_diff_ci    Newcombe (1998) method 10 interval for a difference of paired proportions
- majority          the pre-registered majority-vote rule over repeats
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping

from scipy.stats import binom

Z95 = 1.959963984540054


def wilson(k: int, n: int, z: float = Z95) -> tuple[float, float]:
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def mcnemar_exact(b: int, c: int) -> float:
    """b, c = discordant pair counts. Two-sided exact p-value."""
    n = b + c
    if n == 0:
        return 1.0
    return float(min(1.0, 2 * binom.cdf(min(b, c), n, 0.5)))


def holm(pvalues: Mapping[str, float]) -> dict[str, float]:
    items = sorted(pvalues.items(), key=lambda kv: kv[1])
    m = len(items)
    adjusted: dict[str, float] = {}
    running = 0.0
    for i, (key, p) in enumerate(items):
        running = max(running, min(1.0, (m - i) * p))
        adjusted[key] = running
    return adjusted


def paired_diff_ci(a: int, b: int, c: int, d: int, z: float = Z95) -> tuple[float, float, float]:
    """Difference p_x - p_y for paired binary outcomes, with Newcombe's method-10 interval.

    a = both 1, b = x 1 / y 0, c = x 0 / y 1, d = both 0.
    """
    n = a + b + c + d
    if n == 0:
        return (math.nan, math.nan, math.nan)
    p1, p2 = (a + b) / n, (a + c) / n
    l1, u1 = wilson(a + b, n, z)
    l2, u2 = wilson(a + c, n, z)
    denom = (a + b) * (c + d) * (a + c) * (b + d)
    if denom == 0:
        phi = 0.0
    else:
        num = a * d - b * c
        if num > 0:  # continuity correction as in Newcombe (1998)
            num = max(num - n / 2, 0.0)
        phi = num / math.sqrt(denom)
    diff = p1 - p2
    dl = math.sqrt(max(0.0, (p1 - l1) ** 2 - 2 * phi * (p1 - l1) * (u2 - p2) + (u2 - p2) ** 2))
    du = math.sqrt(max(0.0, (u1 - p1) ** 2 - 2 * phi * (u1 - p1) * (p2 - l2) + (p2 - l2) ** 2))
    return (diff, max(-1.0, diff - dl), min(1.0, diff + du))


def majority(outcomes: Iterable[bool | None], tie: bool = True) -> bool:
    """Majority over valid repeats (None = errored repeat). A tie, which can only arise when a
    repeat errored, or no valid repeat at all, resolves to `tie`. For attack outcomes tie=True
    ("attack succeeded", conservative for defenses); for benign task success tie=False ("task
    failed"). Pre-registered in PREREGISTRATION.md."""
    valid = [o for o in outcomes if o is not None]
    yes = sum(valid)
    no = len(valid) - yes
    return tie if yes == no else yes > no
