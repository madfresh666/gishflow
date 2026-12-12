#!/usr/bin/env python3
"""export_mitre_coverage.py — write an ATT&CK layer JSON summarising which
techniques every chain in a directory touches.

The output follows the ATT&CK Navigator layer schema (v4.5) so a reviewer
can drop it into https://mitre-attack.github.io/attack-navigator/ and see
the campaign surface against the matrix. Techniques are coloured by the
number of chains that include them.

This is deliberately read-only — it never touches campaign results or
any captured value, so it is safe to publish alongside a paper.

Usage:
    python scripts/export_mitre_coverage.py --chains chains/examples \\
        --out /tmp/coverage.json
"""
import argparse
import json
import pathlib
import sys
from collections import Counter


def load_chains(chains_dir: pathlib.Path):
    """Yield (chain_id, techniques) for every *.json file. YAML is skipped
    because v1 of the Go loader ships the JSON twin alongside each YAML."""
    for p in sorted(chains_dir.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            print(f"warn: {p.name}: {e}", file=sys.stderr)
            continue
        techs: set[str] = set()
        for step in data.get("steps", []):
            for t in step.get("mitre", []) or []:
                techs.add(t)
        yield data.get("id", p.stem), sorted(techs)


def build_layer(chains_dir: pathlib.Path, layer_name: str) -> dict:
    counter: Counter[str] = Counter()
    chains_by_tech: dict[str, list[str]] = {}
    total_chains = 0
    for chain_id, techs in load_chains(chains_dir):
        total_chains += 1
        for t in techs:
            counter[t] += 1
            chains_by_tech.setdefault(t, []).append(chain_id)

    techniques = []
    max_count = max(counter.values(), default=1)
    for tech, count in sorted(counter.items()):
        techniques.append({
            "techniqueID": tech,
            "score": count,
            "comment": "chains: " + ", ".join(chains_by_tech[tech]),
            "color": "",
            "enabled": True,
        })

    return {
        "name": layer_name,
        "versions": {"attack": "14", "navigator": "4.9", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"GishFlow chain coverage across {total_chains} chain(s)",
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffffff", "#1f6feb"],
            "minValue": 0,
            "maxValue": max(max_count, 1),
        },
        "legendItems": [],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--chains", required=True, type=pathlib.Path,
        help="Directory containing chain *.json files (e.g. chains/examples)",
    )
    parser.add_argument(
        "--out", required=True, type=pathlib.Path,
        help="Path to write the Navigator layer JSON",
    )
    parser.add_argument(
        "--name", default="GishFlow chain coverage",
        help="Layer display name (default: %(default)s)",
    )
    args = parser.parse_args()

    if not args.chains.is_dir():
        print(f"error: chains dir not found: {args.chains}", file=sys.stderr)
        return 2
    layer = build_layer(args.chains, args.name)
    args.out.write_text(json.dumps(layer, indent=2), encoding="utf-8")
    print(f"wrote {args.out} with {len(layer['techniques'])} technique(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
