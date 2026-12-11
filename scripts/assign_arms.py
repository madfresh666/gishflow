#!/usr/bin/env python3
"""Random A/B assignment for a GishFlow thesis experiment.

Reads a CSV of recipients (one address per row, first column) and writes
two CSVs — arm A (control) and arm B (treatment) — of equal size, using
a caller-supplied random seed so the assignment is reproducible for the
thesis write-up.

The script is deliberately dependency-free (standard library only) so it
runs on the student's laptop without pip install and so the assignment
can be rerun years later from the thesis repo without a specific
scientific-Python stack.

Example:

    python scripts/assign_arms.py pilot.csv --seed 42 \\
      --out-a pilot_control.csv --out-b pilot_treatment.csv
"""

import argparse
import csv
import random
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input", help="CSV of recipients (header row kept)")
    ap.add_argument("--seed", type=int, required=True,
                    help="Random seed — record this in the thesis methods section")
    ap.add_argument("--out-a", required=True, help="Output for arm A (control)")
    ap.add_argument("--out-b", required=True, help="Output for arm B (treatment)")
    ap.add_argument("--ratio", type=float, default=0.5,
                    help="Share going to arm A (default 0.5 = balanced)")
    args = ap.parse_args(argv)

    if not (0.0 < args.ratio < 1.0):
        ap.error("--ratio must be strictly between 0 and 1")

    rows = read_csv(args.input)
    if not rows:
        ap.error(f"{args.input} is empty")
    header, body = rows[0], rows[1:]

    rng = random.Random(args.seed)
    rng.shuffle(body)
    split = int(round(len(body) * args.ratio))
    arm_a, arm_b = body[:split], body[split:]

    write_csv(args.out_a, header, arm_a)
    write_csv(args.out_b, header, arm_b)

    print(f"seed={args.seed}  total={len(body)}  "
          f"A={len(arm_a)}  B={len(arm_b)}  "
          f"A_file={args.out_a}  B_file={args.out_b}")
    return 0


def read_csv(path: str) -> list[list[str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return [row for row in csv.reader(fh)]


def write_csv(path: str, header: list[str], rows: list[list[str]]) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
