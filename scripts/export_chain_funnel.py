#!/usr/bin/env python3
"""Export chain-funnel data from the GishFlow SQLite database.

Pulls the thesis-relevant columns out of chain_states and joins against
campaigns/results so an analysis script can work from a single CSV
without re-implementing the join. Captured input values are *not*
exported — only the step the victim reached and the timestamp — so this
tool cannot leak the hashed secrets the engine stores either.

Dependency-free (stdlib sqlite3). Works on any Python 3.9+.

Example:

    python scripts/export_chain_funnel.py gophish.db --out pilot_all.csv
    python scripts/export_chain_funnel.py gophish.db \\
      --campaign pilot-treatment --out pilot_funnel.csv
"""

import argparse
import csv
import json
import sqlite3
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("db", help="Path to gophish.db (SQLite)")
    ap.add_argument("--campaign",
                    help="Campaign name filter (substring match). Omit to export all.")
    ap.add_argument("--out", required=True, help="Output CSV")
    args = ap.parse_args(argv)

    if not Path(args.db).exists():
        ap.error(f"db file not found: {args.db}")

    conn = sqlite3.connect(args.db)
    conn.row_factory = sqlite3.Row

    where = ""
    params: list = []
    if args.campaign:
        where = "AND c.name LIKE ?"
        params = [f"%{args.campaign}%"]

    sql = f"""
      SELECT
        c.id          AS campaign_id,
        c.name        AS campaign_name,
        c.chain_id    AS chain_id,
        cs.result_id  AS result_id,
        cs.current_step AS terminal_step,
        cs.steps_reached AS steps_reached,
        cs.started_at AS started_at,
        cs.updated_at AS updated_at
      FROM chain_states cs
      JOIN campaigns c ON c.id = cs.campaign_id
      WHERE 1=1 {where}
      ORDER BY c.id, cs.started_at
    """
    rows = conn.execute(sql, params).fetchall()

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow([
            "campaign_id", "campaign_name", "chain_id", "result_id",
            "terminal_step", "n_steps_reached", "started_at", "updated_at",
        ])
        for r in rows:
            n = 0
            try:
                n = len(json.loads(r["steps_reached"] or "[]"))
            except json.JSONDecodeError:
                n = -1  # corrupt row; surface in the dataset
            w.writerow([
                r["campaign_id"], r["campaign_name"], r["chain_id"],
                r["result_id"], r["terminal_step"], n,
                r["started_at"], r["updated_at"],
            ])

    print(f"wrote {len(rows)} rows -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
