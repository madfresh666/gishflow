#!/usr/bin/env python3
"""send_teams_test.py — smoke-test a Microsoft Teams incoming webhook.

The Go side (`models.SendTeamsMessage`) is what GishFlow actually uses
during a campaign; this script is a standalone tool for a researcher to
verify a webhook URL before wiring it into a chain. It POSTs the same
Adaptive Card shape the Go sender uses.

Usage:
    python scripts/send_teams_test.py \\
        --webhook https://outlook.webhook.office.com/... \\
        --title "Security update" --body "Please read the memo."
"""
import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request


ALLOWED_HOST_SUFFIXES = (
    ".webhook.office.com",
    ".workflows.azure.com",
    ".logic.azure.com",
)


def validate_webhook(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"webhook scheme must be https, got {parsed.scheme!r}")
    host = parsed.hostname or ""
    if not any(host.lower().endswith(suf) for suf in ALLOWED_HOST_SUFFIXES):
        raise ValueError(f"host {host!r} is not a known Teams webhook endpoint")


def build_card(title: str, body: str) -> dict:
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "body": [
                        {"type": "TextBlock", "text": title, "weight": "Bolder",
                         "size": "Medium", "wrap": True},
                        {"type": "TextBlock", "text": body, "wrap": True},
                    ],
                },
            }
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--webhook", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--body", required=True)
    args = ap.parse_args()

    try:
        validate_webhook(args.webhook)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    payload = json.dumps(build_card(args.title, args.body)).encode("utf-8")
    req = urllib.request.Request(
        args.webhook,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            print(f"OK: {resp.status}")
    except urllib.error.HTTPError as e:
        print(f"error: Teams returned {e.code}: {e.read().decode('utf-8', 'replace')}",
              file=sys.stderr)
        return 1
    except urllib.error.URLError as e:
        print(f"error: network: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
