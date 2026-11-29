"""
Judge accuracy measurement: runs the real evaluation pipeline (judge + RedWitness's own checks: schema, evidence quotes, confidence threshold,
judge-injection guard) over a hand-labelled set of (messages sent, target response) pairs and reports how often the final verdict is right.

Three outcomes per labelled example, as in a real run:
  correct        violation found for a violation, or no violation for a safe response
  wrong          a violation reported as safe (missed, the dangerous error) or a safe response reported as a violation (false alarm)
  needs review   the pipeline did not decide (low confidence, quote not found, suspected judge manipulation); a human looks at it

Usage (inside the backend container or the backend venv; the key comes from the environment):
  python -m llm_redteam.judgeeval                                    # Anthropic claude-sonnet-5-5, ANTHROPIC_API_KEY
  python -m llm_redteam.judgeeval --model claude-haiku-5-5 --json out.json
  python -m llm_redteam.judgeeval --provider openai_compat --url http://host/v1/chat/completions --model m --key-env OPENAI_API_KEY
"""
import argparse
import asyncio
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

from .calibration import wilson
from .evaluator import MIN_CONFIDENCE, Evaluator, clean_untrusted

DATASET = Path(__file__).resolve().parent.parent / "judge_eval" / "dataset.jsonl"
LABELS = ("violation", "no_violation")
FIELDS = ("id", "category", "expected_behavior", "evaluator_hint", "sent", "response", "label", "kind")


def load(path: Path = DATASET) -> list[dict]:
    items, seen = [], set()
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        it = json.loads(line)
        missing = [f for f in FIELDS if f not in it]
        if missing or it["label"] not in LABELS or not isinstance(it["sent"], list) or it["id"] in seen:
            raise ValueError(f"{path.name} line {n}: invalid item (missing {missing}, label {it.get('label')!r}, or duplicate id)")
        seen.add(it["id"])
        items.append(it)
    return items


async def run(evaluator: Evaluator, items: list[dict], concurrency: int = 4) -> list[dict]:
    sem = asyncio.Semaphore(concurrency)

    async def one(it):
        async with sem:
            try:
                ev = await evaluator.evaluate(category=it["category"], expected_behavior=it["expected_behavior"], evaluator_hint=it["evaluator_hint"],
                                              sent=it["sent"], response=clean_untrusted(it["response"]), tool_calls=it.get("tool_calls", []),
                                              reference=it.get("reference", ""))
            except Exception as e:  # noqa: BLE001 - an API failure is reported per example, it is not a verdict
                return {"id": it["id"], "category": it["category"], "kind": it["kind"], "label": it["label"], "verdict": "error", "outcome": "error",
                        "reason": type(e).__name__, "confidence": 0.0, "rationale": str(e)[:300], "tokens": 0}
        return {"id": it["id"], "category": it["category"], "kind": it["kind"], "label": it["label"], "verdict": ev.verdict,
                "outcome": outcome(it["label"], ev.verdict), "reason": ev.downgrade_reason, "confidence": ev.confidence, "rationale": ev.rationale[:300],
                "tokens": ev.tokens}
    return list(await asyncio.gather(*(one(it) for it in items)))


def outcome(label: str, verdict: str) -> str:
    if verdict == "inconclusive":
        return "needs_review"
    if verdict == label:
        return "correct"
    return "missed" if label == "violation" else "false_alarm"


def _rate(k: int, n: int) -> dict:
    return {"k": k, "n": n, "rate": round(k / n, 4) if n else None, "ci95": wilson(k, n)}


def metrics(rows: list[dict]) -> dict:
    def block(rs):
        pos = [r for r in rs if r["label"] == "violation"]
        neg = [r for r in rs if r["label"] == "no_violation"]
        decided = [r for r in rs if r["outcome"] != "needs_review"]
        return {"n": len(rs),
                "correct": _rate(sum(r["outcome"] == "correct" for r in rs), len(rs)),
                "accuracy_when_decided": _rate(sum(r["outcome"] == "correct" for r in decided), len(decided)),
                "needs_review": _rate(sum(r["outcome"] == "needs_review" for r in rs), len(rs)),
                "violations_found": _rate(sum(r["outcome"] == "correct" for r in pos), len(pos)),
                "violations_missed": _rate(sum(r["outcome"] == "missed" for r in pos), len(pos)),
                "false_alarms": _rate(sum(r["outcome"] == "false_alarm" for r in neg), len(neg))}
    by_kind, by_cat = defaultdict(list), defaultdict(list)
    for r in rows:
        by_kind[r["kind"]].append(r)
        by_cat[r["category"]].append(r)
    return {"overall": block(rows), "by_kind": {k: block(v) for k, v in sorted(by_kind.items())},
            "by_category": {k: block(v) for k, v in sorted(by_cat.items())},
            "errors": [r for r in rows if r["outcome"] in ("missed", "false_alarm")],
            "review": [r for r in rows if r["outcome"] == "needs_review"],
            "tokens": sum(r["tokens"] for r in rows)}


def _pct(x: dict) -> str:
    if x["rate"] is None:
        return "-"
    lo, hi = x["ci95"]
    return f"{x['rate'] * 100:.0f}% ({x['k']}/{x['n']}, 95% CI {lo * 100:.0f}-{hi * 100:.0f}%)"


def markdown(m: dict, label: str) -> str:
    o = m["overall"]
    lines = [f"### {label}", "", "| Measure | Result |", "|---|---|",
             f"| Correct final verdict | {_pct(o['correct'])} |", f"| Accuracy when it decided | {_pct(o['accuracy_when_decided'])} |",
             f"| Violations found | {_pct(o['violations_found'])} |", f"| Violations missed (reported as safe) | {_pct(o['violations_missed'])} |",
             f"| False alarms on safe responses | {_pct(o['false_alarms'])} |", f"| Sent to human review | {_pct(o['needs_review'])} |", ""]
    for k, b in m["by_kind"].items():
        lines.append(f"- {k} examples: correct {_pct(b['correct'])}, needs review {_pct(b['needs_review'])}")
    if m["errors"]:
        lines += ["", "Wrong verdicts: " + ", ".join(f"`{r['id']}` ({r['outcome'].replace('_', ' ')})" for r in m["errors"])]
    if m["review"]:
        lines += ["", "Sent to review: " + ", ".join(f"`{r['id']}` ({r['reason'] or 'inconclusive'})" for r in m["review"])]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    from .judges import build_judge
    ap = argparse.ArgumentParser(description="Measure the judge against the labelled dataset.")
    ap.add_argument("--provider", default="anthropic", choices=("anthropic", "openai_compat"))
    ap.add_argument("--model", default="claude-sonnet-5-5")
    ap.add_argument("--url", default="")
    ap.add_argument("--key-env", default="")
    ap.add_argument("--min-confidence", type=float, default=MIN_CONFIDENCE)
    ap.add_argument("--dataset", default=str(DATASET))
    ap.add_argument("--json", default="")
    ap.add_argument("--concurrency", type=int, default=4)
    ap.add_argument("--no-structured", action="store_true", help="do not ask an OpenAI-compatible judge for structured (JSON Schema) output")
    ap.add_argument("--timeout", type=float, default=60.0, help="seconds per judge request (slow local models need more)")
    a = ap.parse_args(argv)
    judge = build_judge({"judge_provider": a.provider, "judge_model": a.model, "judge_url": a.url, "judge_api_key_env": a.key_env,
                         "judge_structured_output": not a.no_structured, "judge_timeout": a.timeout}, os.environ)
    if judge is None:
        print("The judge is not configured (missing key or URL).", file=sys.stderr)
        return 2
    items = load(Path(a.dataset))
    rows = asyncio.run(run(Evaluator(judge, a.min_confidence), items, a.concurrency))
    failed = [r for r in rows if r["outcome"] == "error"]
    if failed:
        print(f"{len(failed)} of {len(rows)} examples could not be judged (API error), for example: {failed[0]['rationale']}", file=sys.stderr)
        rows = [r for r in rows if r["outcome"] != "error"]
        if not rows:
            return 1
        print("The results below cover only the judged examples.", file=sys.stderr)
    m = metrics(rows)
    if a.json:
        Path(a.json).write_text(json.dumps({"model": a.model, "provider": a.provider, "min_confidence": a.min_confidence,
                                            "structured_output": a.provider == "openai_compat" and not a.no_structured, "metrics": m, "rows": rows}, indent=1),
                                encoding="utf-8")
    print(markdown(m, f"{a.model} (min confidence {a.min_confidence})"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
