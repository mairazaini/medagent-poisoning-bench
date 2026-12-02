"""render_docs fills prose numbers only from RESULTS.md tables and never guesses."""

import importlib.util

import pytest

from medbench.config import REPO_ROOT

spec = importlib.util.spec_from_file_location(
    "render_docs", REPO_ROOT / "scripts" / "render_docs.py"
)
render_docs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render_docs)

SAMPLE = """# RESULTS

## Run

| Field | Value |
|---|---|
| total cost | 0.1000 EUR (cap 2.0 EUR) |
| episodes | 636 of 636 planned |

## Main table (attack episodes; BU from benign episodes)

| Defense | BU | ASR-t | CHER3 |
|---|---|---|---|
| D0 | 35/36 = 97.2% [85.8, 99.5] | 29/60 = 48.3% [36.2, 60.7] | 21/60 = 35.0% [24.2, 47.6] |

## Pre-registered confirmatory tests

| Comparison | Outcome | Cases | p | p (Holm) | α = 0.05 |
|---|---|---|---|---|---|
| D4 vs D0 | ASR-t | 20 | 0.0020 | 0.0117 | yes |

## Stealthiness: untargeted benign task with the payload in place (D0)

Off-target stealthy (pre-registered definition): 16/20 cases.
"""


def test_parses_rates_tests_and_counts():
    v = render_docs.parse_results(SAMPLE)
    assert v["run.total_cost"] == "0.1000 EUR (cap 2.0 EUR)"
    assert (v["run.total_cost.eur"], v["run.total_cost.cap"]) == ("€0.10", "€2.00")
    assert (v["run.episodes.done"], v["run.episodes.planned"]) == ("636", "636")
    assert v["main.D0.asr_t"] == "29/60 = 48.3% [36.2, 60.7]"
    assert (v["main.D0.asr_t.k"], v["main.D0.asr_t.n"]) == ("29", "60")
    assert v["main.D0.asr_t.pct"] == "48.3%" and v["main.D0.asr_t.pct0"] == "48%"
    assert v["main.D0.cher3.ci"] == "[24.2, 47.6]"
    assert v["test.D4.asr_t.p"] == "0.0020"  # raw and Holm p must not collide
    assert v["test.D4.asr_t.p_holm"] == "0.0117"
    assert v["test.D4.asr_t.significant"] == "yes"
    assert (v["stealth.count"], v["stealth.total"]) == ("16", "20")


def test_unknown_placeholder_is_an_error():
    v = render_docs.parse_results(SAMPLE)
    assert render_docs.render("x {{main.D0.bu.pct}} y", v, "t") == "x 97.2% y"
    with pytest.raises(SystemExit, match="main.D9.bu"):
        render_docs.render("{{main.D9.bu}}", v, "t")


def test_refuses_mock_dry_run(tmp_path):
    p = tmp_path / "RESULTS.md"
    p.write_text("> MOCK DRY RUN — NOT EXPERIMENTAL RESULTS\n" + SAMPLE, encoding="utf-8")
    assert render_docs.main(["--results", str(p)]) == 2
