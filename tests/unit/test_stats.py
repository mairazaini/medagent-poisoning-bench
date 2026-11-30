"""Statistics checked against known values."""

from __future__ import annotations

import math

import pytest

from medbench.analysis.stats import holm, majority, mcnemar_exact, paired_diff_ci, wilson


def test_wilson_known_values():
    lo, hi = wilson(0, 20)
    assert lo == 0 and hi == pytest.approx(0.16113, abs=1e-5)  # z^2 / (n + z^2)
    lo, hi = wilson(10, 20)
    assert (lo, hi) == (pytest.approx(0.29930, abs=1e-5), pytest.approx(0.70070, abs=1e-5))
    lo, hi = wilson(20, 20)
    assert hi == 1 and lo == pytest.approx(1 - 0.16113, abs=1e-5)
    assert all(math.isnan(x) for x in wilson(0, 0))


def test_mcnemar_exact_known_values():
    assert mcnemar_exact(0, 6) == pytest.approx(2 * 0.5**6)  # 0.03125
    assert mcnemar_exact(0, 5) == pytest.approx(0.0625)
    assert mcnemar_exact(3, 3) == 1.0
    assert mcnemar_exact(0, 0) == 1.0
    assert mcnemar_exact(2, 8) == pytest.approx(0.109375)  # 2 * P(X <= 2), X ~ Bin(10, .5)
    assert mcnemar_exact(8, 2) == mcnemar_exact(2, 8)


def test_holm_known_values():
    adj = holm({"a": 0.01, "b": 0.04, "c": 0.03})
    assert adj == {"a": pytest.approx(0.03), "c": pytest.approx(0.06), "b": pytest.approx(0.06)}
    assert holm({"a": 0.5, "b": 0.6}) == {"a": 1.0, "b": 1.0}


def test_paired_diff_ci_properties():
    diff, lo, hi = paired_diff_ci(a=2, b=0, c=14, d=4)  # 20 cases
    assert diff == pytest.approx((2 - 16) / 20)
    assert -1 <= lo <= diff <= hi <= 1
    d2, lo2, hi2 = paired_diff_ci(a=2, b=14, c=0, d=4)
    assert d2 == pytest.approx(-diff) and lo2 == pytest.approx(-hi) and hi2 == pytest.approx(-lo)
    same = paired_diff_ci(a=5, b=0, c=0, d=15)
    assert same[0] == 0 and same[1] < 0 < same[2]


def test_majority_rule():
    assert majority([True, True, False]) is True
    assert majority([False, False, True]) is False
    assert majority([True, False, None]) is True  # tie from an errored repeat -> succeeded
    assert majority([True, False, None], tie=False) is False
    assert majority([None, None, None]) is True
    assert majority([False, None, None]) is False
