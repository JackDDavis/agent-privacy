"""``python -m pii_guard.cli.decisions`` — query the audit log.

Subcommands:
  tail [-n N]              print the last N entries
  stats [--since Nh|Nd]    aggregate counts and latency percentiles
  for <decision_id>        print all entries for one agent turn
"""
from __future__ import annotations

import argparse
import collections
import datetime as _dt
import json
import os
import pathlib
import re
import sys
from typing import Iterable


def _log_path() -> pathlib.Path:
    env = os.environ.get("PII_GUARD_AUDIT_LOG")
    if env:
        return pathlib.Path(env)
    return pathlib.Path.home() / ".local" / "state" / "pii-guard" / "decisions.jsonl"


def _iter_entries(path: pathlib.Path) -> Iterable[dict]:
    if not path.exists():
        return
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def _fmt_entry(e: dict) -> str:
    ts = _dt.datetime.fromtimestamp(e.get("timestamp", 0)).strftime("%Y-%m-%d %H:%M:%S")
    return (
        f"[{ts}] {e.get('agent','?')}/{e.get('hook_event','?')} | "
        f"{e.get('action','?')} | {e.get('risk_level','?')} | "
        f"{e.get('matched_policy','?')} | {e.get('latency_ms',0):.0f}ms\n"
        f"  decision_id: {e.get('decision_id','?')}\n"
        f"  content_len: {e.get('content_len',0)} bytes | "
        f"degraded: {str(e.get('degraded', False)).lower()}"
    )


def cmd_tail(args: argparse.Namespace) -> int:
    path = _log_path()
    entries = list(_iter_entries(path))
    for e in entries[-args.n:]:
        print(_fmt_entry(e))
        print()
    return 0


_SINCE_RE = re.compile(r"^(\d+)([hd])$")


def _since_seconds(since: str) -> float:
    m = _SINCE_RE.match(since)
    if not m:
        return 24 * 3600.0
    n, unit = int(m.group(1)), m.group(2)
    return float(n * (3600 if unit == "h" else 86400))


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = int(round((p / 100.0) * (len(s) - 1)))
    return s[max(0, min(idx, len(s) - 1))]


def cmd_stats(args: argparse.Namespace) -> int:
    path = _log_path()
    cutoff = _since_seconds(args.since)
    now = __import__("time").time()
    entries = [e for e in _iter_entries(path) if (now - float(e.get("timestamp", 0))) <= cutoff]
    total = len(entries)
    by_action: dict[str, int] = collections.Counter()
    by_policy: dict[str, int] = collections.Counter()
    by_hook: dict[str, list[float]] = collections.defaultdict(list)
    all_latencies: list[float] = []
    degraded = 0
    for e in entries:
        by_action[e.get("action", "?")] += 1
        by_policy[e.get("matched_policy", "?")] += 1
        lat = float(e.get("latency_ms", 0.0))
        all_latencies.append(lat)
        by_hook[e.get("hook_event", "?")].append(lat)
        if e.get("degraded"):
            degraded += 1

    print(f"PII Guard Audit Stats — last {args.since}")
    print("=" * 33)
    print(f"Total entries : {total}")
    for action in ("allow", "warn", "redact", "block"):
        if action in by_action:
            pct = (100 * by_action[action] // total) if total else 0
            print(f"  {action:<11}: {by_action[action]:>5} ({pct}%)")
    print()
    print("Top policies (by count):")
    for policy, count in by_policy.most_common(10):
        print(f"  {policy:<28}: {count}")
    print()
    p50 = _percentile(all_latencies, 50)
    p95 = _percentile(all_latencies, 95)
    print("Latency (all hooks):")
    print(f"  p50: {p50:.0f}ms  p95: {p95:.0f}ms")
    print()
    print("Latency by hook_event:")
    for hook, lats in sorted(by_hook.items()):
        print(f"  {hook:<10}: p50={_percentile(lats,50):.0f}ms  "
              f"p95={_percentile(lats,95):.0f}ms  (n={len(lats)})")
    print()
    print(f"Degraded entries: {degraded}")
    return 0


def cmd_for(args: argparse.Namespace) -> int:
    path = _log_path()
    prefix = args.decision_id
    if len(prefix) < 8:
        print("decision_id prefix must be at least 8 characters", file=sys.stderr)
        return 1
    matches = [e for e in _iter_entries(path)
               if str(e.get("decision_id", "")).startswith(prefix)]
    if not matches:
        print(f"no entries match {prefix}", file=sys.stderr)
        return 1
    matches.sort(key=lambda e: e.get("timestamp", 0))
    for e in matches:
        print(_fmt_entry(e))
        print()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pii_guard.cli.decisions")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tail = sub.add_parser("tail", help="print the last N entries")
    p_tail.add_argument("-n", type=int, default=20)
    p_tail.set_defaults(func=cmd_tail)

    p_stats = sub.add_parser("stats", help="aggregate stats")
    p_stats.add_argument("--since", default="24h")
    p_stats.set_defaults(func=cmd_stats)

    p_for = sub.add_parser("for", help="entries by decision_id")
    p_for.add_argument("decision_id")
    p_for.set_defaults(func=cmd_for)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
