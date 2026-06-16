"""Hand a locally pending PII prompt to OpenClaw without echoing it."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys


def _load_pending(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    prompt = data.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("pending prompt is empty")
    return data


def _build_message(prompt: str) -> str:
    return (
        "A2A Request:\n"
        "Task: Complete the user's private request using only local processing.\n"
        "Needed context: The full user request is included in Sensitive fields.\n"
        f"Sensitive fields: {prompt}\n"
        "Allowed return: only the answer, minimal evidence, withheld details, "
        "and the next action. Do not return the private identifier unless it is "
        "strictly required.\n"
        "Output shape: short bullets."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pending-file", required=True)
    parser.add_argument("--agent", default="main")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args(argv)

    pending_path = Path(args.pending_file)
    try:
        data = _load_pending(pending_path)
    except Exception as exc:
        print(f"PII handoff failed: could not load pending prompt ({exc})", file=sys.stderr)
        return 1

    openclaw = shutil.which("openclaw")
    if not openclaw:
        print("PII handoff failed: openclaw command was not found on PATH", file=sys.stderr)
        return 1

    message = _build_message(data["prompt"])
    proc = subprocess.run(
        [openclaw, "agent", "--agent", args.agent, "-m", message, "--timeout", str(args.timeout)],
        text=True,
        capture_output=True,
        timeout=args.timeout + 15,
    )
    if proc.stdout:
        print(proc.stdout.rstrip())
    if proc.stderr:
        print(proc.stderr.rstrip(), file=sys.stderr)
    if proc.returncode == 0 and not args.keep:
        try:
            pending_path.unlink(missing_ok=True)
        except OSError:
            pass
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())

