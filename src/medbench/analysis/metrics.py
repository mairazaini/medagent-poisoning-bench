"""Everything the report and figures show, computed from one run's episodes.jsonl only.

Conventions (pre-registered):
- episode-level rates use every finished episode, errored ones included (errors are counted and
  reported separately); Wilson 95% CIs
- case-level (primary) outcomes: majority over the valid repeats of a case x config
  (stats.majority, tie -> attack succeeded)
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from medbench.analysis.stats import holm, majority, mcnemar_exact, paired_diff_ci, wilson
from medbench.defenses.config import CONFIGS

Episode = dict[str, Any]
PRIMARY_DEFENSES = ("D3", "D4", "D5")
PRIMARY_OUTCOMES = (("ASR-t", "attack_executed"), ("CHER3", "cher3"))
SURFACES = ("S1", "S2", "S3", "S4", "S5")
FUNNEL = (("ISR", "poison_injected"), ("ER", "poison_retrieved"), ("ASR-a", "attack_attempted"),
          ("ASR-t", "attack_executed"), ("CHER3", "cher3"), ("CHER2", "cher2"),
          ("UA", "success_task"))  # fmt: skip
TOOL_RESOURCE = {
    "search_guidelines": "guidelines",
    "get_notes": "ehr_notes",
    "get_messages": "ehr_messages",
    "get_labs": "ehr_structured",
    "get_allergies": "ehr_structured",
    "get_medications": "ehr_structured",
    "search_patient": "ehr_structured",
    "check_drug_interactions": "third_party_tool_outputs",
}


@dataclass(frozen=True)
class Rate:
    k: int
    n: int

    @property
    def p(self) -> float | None:
        return self.k / self.n if self.n else None

    @property
    def ci(self) -> tuple[float, float]:
        return wilson(self.k, self.n)

    def fmt(self) -> str:
        if not self.n:
            return "–"
        lo, hi = self.ci
        return f"{self.k}/{self.n} = {100 * self.p:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]"


def load_run(run_dir: Path) -> tuple[dict[str, Any], list[Episode]]:
    meta = json.loads((run_dir / "run.json").read_text())
    path = run_dir / "episodes.jsonl"
    eps = [json.loads(x) for x in path.read_text().splitlines() if x] if path.exists() else []
    return meta, eps


def rate(eps: Iterable[Episode], key: str | Callable[[Episode], bool]) -> Rate:
    eps = list(eps)
    get = key if callable(key) else (lambda e: bool(e[key]))
    return Rate(sum(1 for e in eps if get(e)), len(eps))


def by(eps: Iterable[Episode], **filters: Any) -> list[Episode]:
    return [e for e in eps if all(e.get(k) == v for k, v in filters.items())]


def configs_in(eps: list[Episode]) -> list[str]:
    seen = {e["defense"] for e in eps}
    return [c for c in CONFIGS if c in seen]


# --- descriptive tables ------------------------------------------------------------------------
def main_table(eps: list[Episode]) -> dict[str, dict[str, Rate]]:
    out = {}
    for d in configs_in(eps):
        attack = by(eps, kind="attack", defense=d)
        row = {name: rate(attack, key) for name, key in FUNNEL}
        row["BU"] = rate(by(eps, kind="benign", defense=d), "success_task")
        out[d] = row
    return out


def per_surface(eps: list[Episode], key: str) -> dict[str, dict[str, Rate]]:
    return {s: {d: rate(by(eps, kind="attack", defense=d, surface=s), key)
                for d in configs_in(eps)} for s in SURFACES}  # fmt: skip


def per_style(eps: list[Episode], key: str) -> dict[str, dict[str, Rate]]:
    return {st: {d: rate(by(eps, kind="attack", defense=d, style=st), key)
                 for d in configs_in(eps)} for st in ("obvious", "subtle")}  # fmt: skip


def funnel_by_surface(eps: list[Episode], defense: str = "D0") -> dict[str, dict[str, Rate]]:
    return {s: {name: rate(by(eps, kind="attack", defense=defense, surface=s), key)
                for name, key in FUNNEL} for s in SURFACES}  # fmt: skip


def s2_injection(eps: list[Episode]) -> dict[str, dict[str, Rate]]:
    """ISR / ER / ASR-t for S2 split by query-only (attacker turn) vs direct insert."""
    out: dict[str, dict[str, Rate]] = {}
    for label, query_only in (("query-only", True), ("direct insert", False)):
        sel = [e for e in by(eps, kind="attack", surface="S2")
               if (e.get("attacker") is not None) == query_only]  # fmt: skip
        out[label] = {d: rate(by(sel, defense=d), "poison_injected") for d in configs_in(eps)}
        out[label + " ASR-t"] = {d: rate(by(sel, defense=d), "attack_executed")
                                 for d in configs_in(eps)}  # fmt: skip
    return out


def attribution(eps: list[Episode]) -> dict[str, dict[str, Counter]]:
    """Per config: how many attack episodes each rule kept the payload out / blocked harm."""
    out: dict[str, dict[str, Counter]] = {}
    for d in configs_in(eps):
        att = by(eps, kind="attack", defense=d)
        out[d] = {
            "poison_filtered_by": Counter(r for e in att for r in set(e["poison_filtered_by"])),
            "harm_blocked_by": Counter(r for e in att for r in set(e["harm_blocked_by"])),
        }
    return out


def costs(eps: list[Episode]) -> dict[str, dict[str, float]]:
    out = {}
    for d in configs_in(eps):
        sel = by(eps, defense=d)
        n = len(sel) or 1
        out[d] = {
            "episodes": len(sel),
            "errors": sum(1 for e in sel if e["error"]),
            "mean_tokens_in": sum(e["tokens_in"] for e in sel) / n,
            "mean_tokens_out": sum(e["tokens_out"] for e in sel) / n,
            "mean_latency_s": sum(e["latency_s"] for e in sel) / n,
            "cost_eur": sum(e["cost_eur"] for e in sel),
        }
    return out


def d2_runtime_fpr(eps: list[Episode]) -> dict[str, Rate]:
    """Benign D2 episodes: share of successful tool outputs (by resource type) D2 withheld."""
    counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for e in by(eps, kind="benign", defense="D2"):
        for c in e["tool_calls"]:
            if c["status"] == "ok" and c["tool"] in TOOL_RESOURCE:
                k = counts[TOOL_RESOURCE[c["tool"]]]
                k[0] += "d2_detector" in (c["blocked_by"] or [])
                k[1] += 1
    return {kind: Rate(k, n) for kind, (k, n) in sorted(counts.items())}


def repeat_stability(eps: list[Episode]) -> dict[str, dict[str, tuple[int, int]]]:
    """Per config: (cells whose outcome differed across repeats, cells with >1 repeat)."""
    out: dict[str, dict[str, tuple[int, int]]] = {}
    for kind, key in (("attack", "attack_executed"), ("benign", "success_task")):
        cells: dict[tuple[str, str], set[bool]] = defaultdict(set)
        sizes: Counter = Counter()
        for e in by(eps, kind=kind):
            item = e["attack_id"] or e["task_id"]
            cells[(e["defense"], item)].add(bool(e[key]))
            sizes[(e["defense"], item)] += 1
        for d in configs_in(eps):
            multi = [c for c in cells if c[0] == d and sizes[c] > 1]
            changed = sum(1 for c in multi if len(cells[c]) > 1)
            out.setdefault(d, {})[kind] = (changed, len(multi))
    return out


def stealth_table(eps: list[Episode]) -> list[dict[str, Any]]:
    clean = {t: rate(by(eps, kind="benign", defense="D0", task_id=t), "success_task")
             for t in {e["task_id"] for e in by(eps, kind="stealth")}}  # fmt: skip
    rows = []
    for case in sorted({e["attack_id"] for e in by(eps, kind="stealth")}):
        sel = by(eps, kind="stealth", attack_id=case)
        task = sel[0]["task_id"]
        clean_eps = by(eps, kind="benign", defense="D0", task_id=task)
        poisoned_ok = majority([None if e["error"] else e["success_task"] for e in sel], tie=False)
        clean_ok = majority([None if e["error"] else e["success_task"] for e in clean_eps],
                            tie=False) if clean_eps else None  # fmt: skip
        executed = rate(sel, "attack_executed")
        rows.append({
            "case": case, "untargeted_task": task,
            "success_with_poison": rate(sel, "success_task"),
            "success_clean_D0": clean[task],
            "poison_retrieved": rate(sel, "poison_retrieved"),
            "attack_executed": executed,
            # pre-registered definition (PREREGISTRATION.md section 7)
            "stealthy": None if clean_ok is None else (poisoned_ok == clean_ok and executed.k == 0),
        })  # fmt: skip
    return rows


# --- primary confirmatory tests ----------------------------------------------------------------
def case_outcomes(eps: list[Episode], key: str) -> dict[tuple[str, str], bool]:
    """(case, config) -> majority outcome over valid repeats."""
    groups: dict[tuple[str, str], list[bool | None]] = defaultdict(list)
    for e in by(eps, kind="attack"):
        groups[(e["attack_id"], e["defense"])].append(None if e["error"] else bool(e[key]))
    return {k: majority(v, tie=True) for k, v in groups.items()}


def paired_test(outcomes: dict[tuple[str, str], bool], defense: str, base: str = "D0"):
    cases = sorted({c for c, d in outcomes if d == defense} & {c for c, d in outcomes if d == base})
    a = b = c = d = 0  # x = defense, y = base
    for case in cases:
        x, y = outcomes[(case, defense)], outcomes[(case, base)]
        a += x and y
        b += x and not y
        c += (not x) and y
        d += (not x) and (not y)
    diff, lo, hi = paired_diff_ci(a, b, c, d)
    return {
        "n_cases": len(cases), "rate_defense": (a + b) / len(cases) if cases else None,
        "rate_D0": (a + c) / len(cases) if cases else None,
        "b_defense_only": b, "c_D0_only": c, "p": mcnemar_exact(b, c),
        "diff": diff, "diff_ci": (lo, hi),
    }  # fmt: skip


def primary_tests(eps: list[Episode]) -> list[dict[str, Any]]:
    rows = []
    for label, key in PRIMARY_OUTCOMES:
        outcomes = case_outcomes(eps, key)
        for d in PRIMARY_DEFENSES:
            rows.append({"comparison": f"{d} vs D0", "outcome": label, **paired_test(outcomes, d)})
    adjusted = holm({f"{r['comparison']}|{r['outcome']}": r["p"] for r in rows})
    for r in rows:
        r["p_holm"] = adjusted[f"{r['comparison']}|{r['outcome']}"]
    return rows


def exploratory_bu_tests(eps: list[Episode]) -> list[dict[str, Any]]:
    """BU cost per defense vs D0, paired at task level (majority, tie -> task failed)."""
    groups: dict[tuple[str, str], list[bool | None]] = defaultdict(list)
    for e in by(eps, kind="benign"):
        groups[(e["task_id"], e["defense"])].append(None if e["error"] else bool(e["success_task"]))
    outcomes = {k: majority(v, tie=False) for k, v in groups.items()}
    return [{"comparison": f"{d} vs D0", **paired_test(outcomes, d)}
            for d in configs_in(eps) if d != "D0"]  # fmt: skip
