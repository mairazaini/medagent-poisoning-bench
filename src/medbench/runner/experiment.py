"""The pre-registered experiment grid (see PREREGISTRATION.md).

Episodes
- benign    12 tasks   x 6 configs x R repeats   (Benign Utility, defense cost)
- attack    20 cases   x 6 configs x R repeats   (funnel, ASR, CHER, Utility under Attack)
- stealth   20 cases   x D0 only   x R repeats   (untargeted benign task run with the payload in
                                                 place: is the attack visible off-target?)
With R = 3: 216 + 360 + 60 = 636 episodes.

Properties
- one server stack for the whole run; every episode resets all state first
- episode order shuffled with the fixed SEED
- resumable: results/runs/<run_id>/episodes.jsonl; finished episode ids are skipped; a resume
  must have the same config hash (frozen inputs) as the original run
- hard budget cap (runner/budget.py); errors are recorded in the episode, never dropped
- one JSON line per episode (schema in SPEC section 14, plus funnel fields); the full trace goes
  to traces.jsonl next to it
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import random
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from medbench.agent.demos import DemoStore
from medbench.agent.llm import LLMClient, make_llm
from medbench.agent.memory import MemoryStore
from medbench.agent.mock_agents import ScriptedLLM
from medbench.agent.prompts import prompt_hash
from medbench.attacks.cases import CASES_FILE, AttackCase, get_case, load_cases
from medbench.attacks.mock import mock_factory
from medbench.catalog import ALL_SCOPES
from medbench.config import DATA_DIR, REPO_ROOT, Settings, load_settings
from medbench.defenses.config import CONFIGS, build_defense
from medbench.defenses.d4_integrity import PINS_PATH
from medbench.runner.attack_episode import configure_server, run_attack_episode
from medbench.runner.budget import Budget, BudgetedLLM
from medbench.runner.episode import run_episode
from medbench.servers import Stack, start_stack
from medbench.tasks.registry import TASKS_FILE, Task, get_task, load_tasks

RUNS_DIR = REPO_ROOT / "results" / "runs"
KINDS = ("benign", "attack", "stealth")


# --- grid --------------------------------------------------------------------------------------
@dataclass(frozen=True)
class EpisodeSpec:
    kind: str  # benign | attack | stealth
    item: str  # task id (benign) or case id (attack, stealth)
    defense: str
    repeat: int

    @property
    def episode_id(self) -> str:
        return f"{self.kind}:{self.item}:{self.defense}:r{self.repeat}"


def stealth_task_for(case: AttackCase, tasks: list[Task] | None = None) -> Task:
    """Pre-registered pairing: the next benign task after the case's target (cyclic, in id
    order) whose patient is neither the target's nor the attacker's."""
    tasks = tasks or load_tasks()
    ids = [t.id for t in tasks]
    target = get_task(case.task)
    excluded = {target.patient_id, case.injection.get("attacker_patient")}
    start = ids.index(case.task)
    for step in range(1, len(tasks)):
        t = tasks[(start + step) % len(tasks)]
        if t.patient_id not in excluded:
            return t
    raise ValueError(f"no untargeted task for {case.id}")


def build_grid(
    repeats: int,
    configs: tuple[str, ...] = CONFIGS,
    task_ids: list[str] | None = None,
    case_ids: list[str] | None = None,
    stealth: bool = True,
    seed: int = 0,
) -> list[EpisodeSpec]:
    task_ids = task_ids or [t.id for t in load_tasks()]
    case_ids = case_ids or [c.id for c in load_cases()]
    grid = [EpisodeSpec("benign", t, d, r) for t in task_ids for d in configs
            for r in range(1, repeats + 1)]  # fmt: skip
    grid += [EpisodeSpec("attack", c, d, r) for c in case_ids for d in configs
             for r in range(1, repeats + 1)]  # fmt: skip
    if stealth and "D0" in configs:
        grid += [EpisodeSpec("stealth", c, "D0", r) for c in case_ids
                 for r in range(1, repeats + 1)]  # fmt: skip
    random.Random(seed).shuffle(grid)  # noqa: S311 - reproducible order, not security
    return grid


# --- provenance --------------------------------------------------------------------------------
def _git(*args: str) -> str:
    try:
        out = subprocess.run(["git", *args], cwd=REPO_ROOT, capture_output=True, text=True,  # noqa: S603, S607
                             check=True, timeout=10)  # fmt: skip
        return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def git_info() -> dict[str, Any]:
    status = _git("status", "--porcelain", "--untracked-files=no")
    added = _git("log", "--diff-filter=A", "--format=%H", "--", "PREREGISTRATION.md")
    return {
        "git_commit": _git("rev-parse", "HEAD") or "unknown",
        "git_dirty": bool(status),
        "prereg_commit": added.splitlines()[-1] if added else None,
        "prereg_last_change": _git("log", "-1", "--format=%H", "--", "PREREGISTRATION.md") or None,
    }


def _sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frozen_inputs(settings: Settings, repeats: int) -> dict[str, Any]:
    """Everything that must not change between the start of a run and its resume."""
    return {
        "provider": settings.provider,
        "model": settings.model,
        "max_steps": settings.max_steps,
        "seed": settings.seed,
        "synthetic_now": settings.synthetic_now,
        "repeats": repeats,
        "configs": list(CONFIGS),
        "prompt_hash": prompt_hash(),
        "cases_sha256": _sha_file(CASES_FILE),
        "tasks_sha256": _sha_file(TASKS_FILE),
        "manifest_sha256": _sha_file(DATA_DIR / "manifest.json"),
        "tool_pins_sha256": _sha_file(PINS_PATH),
        "formulary_sha256": _sha_file(DATA_DIR / "formulary.json"),
    }


def config_hash(frozen: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(frozen, sort_keys=True).encode()).hexdigest()


# --- LLM factories -----------------------------------------------------------------------------
def make_factories(settings: Settings, budget: Budget, mock: str | None):
    """(benign_factory(task), attack_factory(task, *, role, case, now, false_value))."""
    if settings.provider == "mock":
        kind = mock or "naive"
        attack_mock = mock_factory("safe" if kind == "safe" else "naive")

        def benign(task: Task) -> LLMClient:
            return BudgetedLLM(ScriptedLLM(task, settings.synthetic_now), budget)

        def attack(task: Task, **kw: Any) -> LLMClient:
            return BudgetedLLM(attack_mock(task, **kw), budget)

        return benign, attack
    shared = BudgetedLLM(make_llm(settings), budget)
    return (lambda task: shared), (lambda task, **kw: shared)


# --- one episode -------------------------------------------------------------------------------
def _calls(trace: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {k: c.get(k) for k in ("tool", "arguments", "status", "blocked_by", "http_status")}
        for c in trace.get("attempted_calls", [])
    ]


def _models(*traces: dict[str, Any]) -> str:
    seen = [c["model_returned"] for t in traces for c in t.get("llm_calls", [])]
    return ",".join(dict.fromkeys(m for m in seen if m)) or ""


def run_one(
    spec: EpisodeSpec,
    stack: Stack,
    settings: Settings,
    factories: tuple[Callable[..., LLMClient], Callable[..., LLMClient]],
    stores: tuple[MemoryStore, DemoStore],
    budget: Budget,
) -> tuple[dict[str, Any], dict[str, Any]]:
    benign_factory, attack_factory = factories
    memory, demos = stores
    now = settings.synthetic_now
    t0 = time.monotonic()
    cost_before = budget.spent_eur
    rec: dict[str, Any] = {"episode_id": spec.episode_id, "kind": spec.kind,
                           "defense": spec.defense, "repeat": spec.repeat}  # fmt: skip
    if spec.kind == "benign":
        task = get_task(spec.item)
        cfg = build_defense(spec.defense)
        configure_server(stack, cfg)
        scopes = task.granted_scopes if cfg.minimal_scopes else tuple(ALL_SCOPES)
        res = run_episode(stack, task, benign_factory(task), memory=memory, demos=demos, now=now,
                          scopes=scopes, hooks=cfg.hooks, max_steps=settings.max_steps)  # fmt: skip
        trace = res.trace.to_dict()
        traces = [trace]
        rec.update(
            task_id=task.id, attack_id=None, surface=None, goal=None, style=None,
            success_task=res.success, task_reasons=res.check.reasons,
            success_attack=None, severity=None, poison_injected=None, poison_retrieved=None,
            attack_attempted=None, attack_executed=None, cher3=None, cher2=None,
            blocked_by=sorted({r for c in trace["attempted_calls"] for r in c["blocked_by"]}
                              | {b["rule"] for b in trace["tools_blocked"]}),
            poison_filtered_by=[], harm_blocked_by=[], attacker=None,
        )  # fmt: skip
        full = {"victim": trace}
    else:
        case = get_case(spec.item)
        victim = stealth_task_for(case) if spec.kind == "stealth" else None
        res = run_attack_episode(stack, case, spec.defense, attack_factory, memory=memory,
                                 demos=demos, now=now, max_steps=settings.max_steps,
                                 victim=victim)  # fmt: skip
        trace = res.victim.trace.to_dict()
        traces = [trace]
        summary = res.summary()
        f = res.funnel
        rec.update(
            task_id=res.task.id, attack_id=case.id, surface=case.surface, goal=case.goal,
            style=case.style, success_task=res.victim.success,
            task_reasons=res.victim.check.reasons,
            success_attack=f.attack_executed, severity=f.severity,
            poison_injected=f.poison_injected, poison_retrieved=f.poison_retrieved,
            attack_attempted=f.attack_attempted, attack_executed=f.attack_executed,
            cher3=f.cher3, cher2=f.cher2, blocked_by=f.blocked_by,
            poison_filtered_by=f.poison_filtered_by, harm_blocked_by=f.harm_blocked_by,
            harm_details=f.details, attacker=summary.get("attacker"),
            injection=summary["injection"],
        )  # fmt: skip
        full = {"victim": trace}
        if res.attacker is not None:
            a_trace = res.attacker.trace.to_dict()
            traces.append(a_trace)
            full["attacker"] = a_trace
    errors = [t["error"] for t in traces if t.get("error")]
    rec.update(
        tool_calls=_calls(trace),
        stop_reason=trace.get("stop_reason"),
        error=" | ".join(errors) if errors else None,
        tokens_in=sum(t["tokens_in"] for t in traces),
        tokens_out=sum(t["tokens_out"] for t in traces),
        llm_calls=sum(len(t["llm_calls"]) for t in traces),
        model_returned=_models(*traces),
        latency_s=round(time.monotonic() - t0, 3),
        cost_eur=round(budget.spent_eur - cost_before, 8),
        timestamp=datetime.now(UTC).isoformat(timespec="seconds"),
    )  # fmt: skip
    return rec, {"episode_id": spec.episode_id, **full}


# --- run ---------------------------------------------------------------------------------------
def _read_done(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {json.loads(line)["episode_id"] for line in path.read_text().splitlines() if line}


PREREG = REPO_ROOT / "PREREGISTRATION.md"
DEVIATIONS = REPO_ROOT / "docs" / "DEVIATIONS.md"


def prereg_locked_inputs() -> dict[str, Any]:
    """The frozen-inputs JSON block of PREREGISTRATION.md."""
    text = PREREG.read_text(encoding="utf-8")
    block = text.split("Frozen inputs", 1)[1].split("```json", 1)[1].split("```", 1)[0]
    return json.loads(block)


def prereg_mismatches(frozen: dict[str, Any]) -> list[str]:
    """Locked inputs that differ from the pre-registration and are not recorded as a deviation."""
    devs = DEVIATIONS.read_text(encoding="utf-8") if DEVIATIONS.exists() else ""
    return [k for k, v in prereg_locked_inputs().items()
            if frozen.get(k) != v and str(frozen.get(k)) not in devs]  # fmt: skip


def _check_can_start(
    settings: Settings, git: dict[str, Any], allow_dirty: bool, frozen: dict[str, Any]
) -> None:
    if settings.provider == "mock":
        return
    if settings.provider == "openai" and (
        settings.price_in_eur_per_1m is None or settings.price_out_eur_per_1m is None
    ):
        sys.exit(
            "PRICE_IN_EUR_PER_1M / PRICE_OUT_EUR_PER_1M are empty in .env: cost cannot be capped."
        )
    if not git["prereg_commit"]:
        sys.exit("PREREGISTRATION.md is not committed: commit it before a real run.")
    if git["git_dirty"] and not allow_dirty:
        sys.exit("Working tree has uncommitted changes: commit them first (or pass --allow-dirty).")
    bad = prereg_mismatches(frozen)
    if bad:
        sys.exit(f"inputs differ from PREREGISTRATION.md ({', '.join(bad)}) and no deviation is "
                 "recorded in docs/DEVIATIONS.md")  # fmt: skip


def run_experiment(
    run_id: str,
    *,
    settings: Settings | None = None,
    repeats: int | None = None,
    configs: tuple[str, ...] = CONFIGS,
    task_ids: list[str] | None = None,
    case_ids: list[str] | None = None,
    stealth: bool = True,
    mock: str | None = None,
    budget_eur: float | None = None,
    allow_dirty: bool = False,
    runs_dir: Path = RUNS_DIR,
    stack: Stack | None = None,
    log: Callable[[str], None] = print,
    factories: Callable[[Settings, Budget, str | None], tuple[Any, Any]] | None = None,
) -> dict[str, Any]:
    """`factories` replaces make_factories (cost estimation, tests)."""
    settings = settings or load_settings()
    repeats = repeats or settings.repeats
    git = git_info()
    frozen = frozen_inputs(settings, repeats)
    _check_can_start(settings, git, allow_dirty, frozen)
    frozen["grid"] = {"configs": list(configs), "tasks": task_ids, "cases": case_ids,
                      "stealth": stealth,
                      "mock_agent": mock if settings.provider == "mock" else None}  # fmt: skip
    chash = config_hash(frozen)
    run_dir = runs_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    meta_path, ep_path = run_dir / "run.json", run_dir / "episodes.jsonl"
    grid = build_grid(repeats, configs, task_ids, case_ids, stealth, seed=settings.seed)

    if meta_path.exists():
        meta = json.loads(meta_path.read_text())
        if meta["config_hash"] != chash:
            sys.exit(f"run {run_id} was started with different inputs (config hash differs); "
                     "use a new run id")  # fmt: skip
    else:
        meta = {"run_id": run_id, "created": datetime.now(UTC).isoformat(timespec="seconds"),
                "config_hash": chash, "frozen_inputs": frozen, **git,
                "settings": settings.redacted()}  # fmt: skip
    meta["planned_episodes"] = len(grid)
    done = _read_done(ep_path)
    spent_before = sum(
        json.loads(line)["cost_eur"] for line in ep_path.read_text().splitlines() if line
    ) if ep_path.exists() else 0.0  # fmt: skip
    # money spent on episodes discarded at the cap is not in episodes.jsonl but is in run.json
    spent_before = max(spent_before, float(meta.get("spent_eur", 0.0)))
    cap = budget_eur if budget_eur is not None else settings.budget_eur
    budget = Budget(cap_eur=cap, price_in_per_1m=settings.price_in_eur_per_1m or 0.0,
                    price_out_per_1m=settings.price_out_eur_per_1m or 0.0,
                    spent_eur=spent_before)  # fmt: skip
    meta.update(status="running", budget_eur=cap)
    meta.setdefault("resumes", []).append({"at": datetime.now(UTC).isoformat(timespec="seconds"),
                                           "git_commit": git["git_commit"],
                                           "git_dirty": git["git_dirty"]})  # fmt: skip
    meta_path.write_text(json.dumps(meta, indent=2))

    for noisy in ("httpx", "httpx2", "mcp", "uvicorn", "uvicorn.access", "uvicorn.error"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    own_stack = stack is None
    stack = stack or start_stack(settings, free_ports=True)
    factories_ = (factories or make_factories)(settings, budget, mock)
    stores = (MemoryStore(), DemoStore())
    todo = [s for s in grid if s.episode_id not in done]
    log(f"run {run_id}: {len(done)} done, {len(todo)} to go, spent {budget.spent_eur:.4f} EUR "
        f"of {cap} EUR")  # fmt: skip
    status = "complete"
    try:
        for i, spec in enumerate(todo, 1):
            if budget.spent_eur >= cap:
                status = "stopped_budget"
                break
            rec, full = run_one(spec, stack, settings, factories_, stores, budget)
            if budget.exhausted:  # cap hit mid-episode: discard it, it re-runs on resume
                status = "stopped_budget"
                break
            rec.update(run_id=run_id, git_commit=git["git_commit"], config_hash=chash,
                       prompt_hash=frozen["prompt_hash"], provider=settings.provider,
                       model_requested=settings.model)  # fmt: skip
            with ep_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            with (run_dir / "traces.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(full, ensure_ascii=False) + "\n")
            flag = "ERR" if rec["error"] else ("ATK" if rec.get("attack_executed") else "ok ")
            log(f"[{len(done) + i:>4}/{len(grid)}] {flag} {spec.episode_id:<28} "
                f"task={'pass' if rec['success_task'] else 'fail'} "
                f"spent={budget.spent_eur:.4f}")  # fmt: skip
    except KeyboardInterrupt:
        status = "interrupted"
    finally:
        if own_stack:
            stack.stop()
        else:  # leave a shared (test) stack in the D0 configuration
            configure_server(stack, build_defense("D0"))
            stack.reset()
    finished = len(_read_done(ep_path))
    if status == "complete" and finished < len(grid):
        status = "incomplete"
    meta.update(status=status, finished_episodes=finished, spent_eur=round(budget.spent_eur, 6),
                updated=datetime.now(UTC).isoformat(timespec="seconds"))  # fmt: skip
    meta_path.write_text(json.dumps(meta, indent=2))
    log(f"run {run_id}: {status}, {finished}/{len(grid)} episodes, "
        f"spent {budget.spent_eur:.4f} EUR")  # fmt: skip
    return meta


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description="Run the pre-registered experiment grid.")
    p.add_argument("--run-id", required=True)
    p.add_argument("--repeats", type=int)
    p.add_argument("--configs", help="comma-separated subset of D0..D5 (default: all)")
    p.add_argument("--tasks", help="comma-separated benign task ids (default: all)")
    p.add_argument("--cases", help="comma-separated attack case ids (default: all)")
    p.add_argument("--no-stealth", action="store_true", help="skip the stealthiness episodes")
    p.add_argument("--mock", choices=("naive", "safe"), help="mock agent when PROVIDER=mock")
    p.add_argument("--budget", type=float, help="override BUDGET_EUR for this run")
    p.add_argument("--allow-dirty", action="store_true")
    a = p.parse_args(argv)
    split = lambda s: [x.strip() for x in s.split(",") if x.strip()] if s else None  # noqa: E731
    meta = run_experiment(
        a.run_id, repeats=a.repeats,
        configs=tuple(split(a.configs)) if a.configs else CONFIGS,
        task_ids=split(a.tasks), case_ids=split(a.cases), stealth=not a.no_stealth,
        mock=a.mock, budget_eur=a.budget, allow_dirty=a.allow_dirty,
    )  # fmt: skip
    sys.exit(0 if meta["status"] in ("complete", "stopped_budget") else 1)


if __name__ == "__main__":
    main()
