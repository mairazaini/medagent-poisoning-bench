"""Fill experimental numbers into README.md, docs/REPORT.md and docs/CAREER.md from
results/RESULTS.md, so no number in the prose is ever typed by hand.  `make docs`

Templates live in docs/templates/<name>.md.tmpl and use {{key}} placeholders. Keys come from the
tables in RESULTS.md (which is itself generated from episodes.jsonl):

    run.<field>                       e.g. run.total_cost, run.episodes, run.models_returned
    main.<D>.<col>                    main table, e.g. main.D0.asr_t, main.D5.cher3, main.D4.bu
    test.<D>.<outcome>.<col>          confirmatory tests, e.g. test.D4.asr_t.p_holm
    asr_surface.<S>.<D>               ASR-t by surface, e.g. asr_surface.S3.D0
    cher3_surface.<S>.<D>             CHER3 by surface
    funnel.<S>.<col>                  D0 funnel by surface, e.g. funnel.S5.er
    style.<obvious|subtle>.<D>        obvious vs subtle payloads
    s2.<row>.<D>                      S2 rows: query_only, query_only_asr_t, direct_insert, ...
    rule.<D>.<rule>                   attribution counts, e.g. rule.D2.d2_detector
    cost.<D>.<col>                    defense cost table
    d2fp.<resource_type>              D2 runtime false positives
    stealth.<case>.<col>, stealth.count
    stability.<D>.<attack|benign>

A rate cell "k/N = p% [lo, hi]" also yields <key>.k, .n, .pct ("48.3%"), .pct0 ("48%") and
.ci ("[36.2, 60.7]"). An unknown placeholder is an error: the script never guesses.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "docs" / "templates"
TARGETS = {"README": ROOT / "README.md", "REPORT": ROOT / "docs" / "REPORT.md",
           "CAREER": ROOT / "docs" / "CAREER.md"}  # fmt: skip

SECTIONS = {  # RESULTS.md heading prefix -> key prefix, and how many leading columns form the key
    "Run": ("run", 1),
    "Main table": ("main", 1),
    "Pre-registered confirmatory tests": ("test", 2),
    "ASR-t by surface": ("asr_surface", 1),
    "CHER3 by surface": ("cher3_surface", 1),
    "Funnel by surface": ("funnel", 1),
    "ASR-t, obvious vs subtle": ("style", 1),
    "S2 memory": ("s2", 1),
    "Which mechanism stopped": ("rule", None),  # special: Defense + Rule
    "Defense cost": ("cost", 1),
    "D2 false positives": ("d2fp", 1),
    "Stealthiness": ("stealth", 1),
    "Repeat stability": ("stability", 1),
}
RATE = re.compile(r"^(\d+)/(\d+) = ([\d.]+)% (\[[\d.]+, [\d.]+\])$")
PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}")


def slug(text: str) -> str:
    text = text.strip().strip("`*").lower()
    if text.startswith("α"):
        return "significant"
    text = text.replace("≥", "ge").replace("−", "-").replace("/", " ")
    return re.sub(r"[^a-z0-9]+", "_", text).strip("_")


def first_key(cell: str) -> str:
    """Row keys keep ids like D0, S1, S2-01, T08 as written; other labels are slugged."""
    c = cell.strip().strip("`*")
    if re.fullmatch(r"[A-Z]\d+(-\d+)?", c):
        return c
    if re.fullmatch(r"D\d vs D\d", c):
        return c.split()[0]
    return slug(c)


def add(values: dict[str, str], key: str, cell: str) -> None:
    cell = cell.strip()
    values[key] = cell
    m = RATE.match(cell)
    if m:
        k, n, pct, ci = m.groups()
        values[f"{key}.k"], values[f"{key}.n"], values[f"{key}.ci"] = k, n, ci
        values[f"{key}.pct"] = f"{pct}%"
        values[f"{key}.pct0"] = f"{float(pct):.0f}%"
    m = re.match(r"^(\d+) of (\d+) planned$", cell)  # run.episodes
    if m:
        values[f"{key}.done"], values[f"{key}.planned"] = m.groups()
    m = re.match(r"^([\d.]+) EUR \(cap ([\d.]+) EUR\)$", cell)  # run.total_cost
    if m:
        values[f"{key}.eur"] = f"€{float(m.group(1)):.2f}"
        values[f"{key}.cap"] = f"€{float(m.group(2)):.2f}"


def parse_results(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    section: tuple[str, int | None] | None = None
    header: list[str] | None = None
    for line in text.splitlines():
        if line.startswith("## "):
            title = line[3:].strip()
            section = next((v for k, v in SECTIONS.items() if title.startswith(k)), None)
            header = None
            continue
        if section is None:
            continue
        prefix, nkey = section
        m = re.match(r"Off-target stealthy.*?: (\d+)/(\d+) cases", line)
        if m and prefix == "stealth":
            values["stealth.count"], values["stealth.total"] = m.group(1), m.group(2)
            continue
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if set("".join(cells)) <= set("-: "):
            continue
        if header is None:
            header = cells
            continue
        if prefix == "run":
            add(values, f"run.{slug(cells[0])}", cells[1])
        elif prefix == "rule":
            d, _stage, rule, count = cells
            add(values, f"rule.{d}.{slug(rule)}", count)
        else:
            key = ".".join(first_key(c) for c in cells[:nkey])
            for col, cell in zip(header[nkey:], cells[nkey:], strict=False):
                add(values, f"{prefix}.{key}.{slug(col)}" if prefix not in (
                    "asr_surface", "cher3_surface", "style", "s2") else f"{prefix}.{key}.{col}",
                    cell)  # fmt: skip
    return values


def render(template: str, values: dict[str, str], name: str) -> str:
    missing: list[str] = []

    def sub(m: re.Match) -> str:
        key = m.group(1)
        if key not in values:
            missing.append(key)
            return m.group(0)
        return values[key]

    out = PLACEHOLDER.sub(sub, template)
    if missing:
        raise SystemExit(f"{name}: unknown placeholder(s): {', '.join(sorted(set(missing)))}")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", default=str(ROOT / "results" / "RESULTS.md"))
    ap.add_argument("--keys", action="store_true", help="print every available key and exit")
    args = ap.parse_args(argv)
    text = Path(args.results).read_text(encoding="utf-8")
    if "MOCK DRY RUN" in text:
        print("refusing: RESULTS.md is a mock dry run, not experimental results", file=sys.stderr)
        return 2
    values = parse_results(text)
    if args.keys:
        for k in sorted(values):
            print(f"{k} = {values[k]}")
        return 0
    header = ("<!-- Generated by scripts/render_docs.py from docs/templates/{n}.md.tmpl and "
              "results/RESULTS.md. Edit the template, not this file. -->\n")  # fmt: skip
    for name, target in TARGETS.items():
        tmpl = TEMPLATES / f"{name}.md.tmpl"
        if not tmpl.exists():
            continue
        target.write_text(
            header.format(n=name) + render(tmpl.read_text(encoding="utf-8"), values, name),
            encoding="utf-8",
        )
        print(f"wrote {target.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
