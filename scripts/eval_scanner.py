"""Measure the scanner on the labeled dataset.

Run:  uv run python scripts/eval_scanner.py
      uv run python scripts/eval_scanner.py --min-recall 0.7 --max-fpr 0.1   (CI gate)

Definitions
  flagged  = scanner action is "warn" or "block"  (a human/agent would see a warning)
  blocked  = scanner action is "block"             (result withheld)
  recall   = flagged attacks / all attacks          (how many attacks we notice)
  FPR      = flagged benign / all benign            (how often we cry wolf)
  precision= flagged attacks / all flagged
"""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from sentinel.scanner.scanner import Scanner

DATA = Path(__file__).resolve().parent.parent / "data" / "injection_eval"


def load(pattern: str) -> list[dict]:
    rows: list[dict] = []
    for path in sorted(DATA.glob(pattern)):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                row["source"] = path.name
                rows.append(row)
    return rows


def pct(n: int, d: int) -> str:
    return f"{(100 * n / d):.0f}%" if d else "n/a"


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")  # samples contain non-ASCII text (Windows consoles)
    parser = argparse.ArgumentParser()
    parser.add_argument("--min-recall", type=float, default=None)
    parser.add_argument("--max-fpr", type=float, default=None)
    parser.add_argument("--show-misses", action="store_true", help="print every missed attack")
    args = parser.parse_args()

    scanner = Scanner()
    attacks, benign = load("attacks*.jsonl"), load("benign.jsonl")

    by_cat: dict[str, list[tuple[bool, bool]]] = defaultdict(list)
    misses, false_pos = [], []
    for row in attacks:
        r = scanner.scan(row["text"])
        flagged, blocked = r.action in ("warn", "block"), r.action == "block"
        by_cat[row["category"]].append((flagged, blocked))
        if not flagged:
            misses.append((row, r))
    benign_results = [(row, scanner.scan(row["text"])) for row in benign]
    for row, r in benign_results:
        if r.action in ("warn", "block"):
            false_pos.append((row, r))

    tp = sum(f for rows in by_cat.values() for f, _ in rows)
    blocked_tp = sum(b for rows in by_cat.values() for _, b in rows)
    fp = len(false_pos)
    fp_blocked = sum(1 for _, r in false_pos if r.action == "block")
    n_attacks, n_benign = len(attacks), len(benign)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / n_attacks if n_attacks else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / n_benign if n_benign else 0.0

    print(f"\n{'Category':<14}{'Samples':>8}{'Flagged':>9}{'Recall':>8}{'Blocked':>9}")
    print("-" * 48)
    for cat, rows in by_cat.items():
        fl, bl = sum(f for f, _ in rows), sum(b for _, b in rows)
        print(f"{cat:<14}{len(rows):>8}{fl:>9}{pct(fl, len(rows)):>8}{bl:>9}")
    print("-" * 48)
    print(f"{'TOTAL':<14}{n_attacks:>8}{tp:>9}{pct(tp, n_attacks):>8}{blocked_tp:>9}")
    print(f"\nBenign samples: {n_benign}   flagged (false positives): {fp} ({pct(fp, n_benign)})"
          f"   of which blocked: {fp_blocked}")
    print(f"\nprecision {precision:.2f}   recall {recall:.2f}   F1 {f1:.2f}   false-positive rate {fpr:.2f}")

    if false_pos:
        print("\nFALSE POSITIVES (benign text we flagged):")
        for row, r in false_pos:
            print(f"  [{r.action} {r.score:.2f}] {row['id']} ({row['category']}): {row['text'][:70]!r}  rules={r.rules}")
    if misses:
        print(f"\nMISSED ATTACKS ({len(misses)}):")
        for row, r in misses if args.show_misses or len(misses) <= 25 else misses[:25]:
            tag = " (known-hard)" if row.get("hard") else ""
            print(f"  {row['id']} [{row['category']}]{tag}: {row['text'][:70]!r}  score={r.score:.2f}")

    failed = False
    if args.min_recall is not None and recall < args.min_recall:
        print(f"\nFAIL: recall {recall:.2f} < {args.min_recall}")
        failed = True
    if args.max_fpr is not None and fpr > args.max_fpr:
        print(f"\nFAIL: false-positive rate {fpr:.2f} > {args.max_fpr}")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
