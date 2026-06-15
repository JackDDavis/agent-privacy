from __future__ import annotations

import fcntl
import json
import os
import re
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import requests
from .hook_models import (
    AuditEntry,
    FilterScanResponse,
    HandoffRequest,
    HookAction,
    LocalAgentConfig,
    MinimalSafeResult,
    PolicyDecisionResponse,
    RiskLevel,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FILTER_CONFIG_PATH = Path.home() / ".config" / "privacy-filter" / "config.json"
DEFAULT_FILTER_HOST = "http://localhost:8005"


def _load_filter_host() -> str:
    host = os.environ.get("PRIVACY_FILTER_HOST")
    if host:
        return host.rstrip("/")

    try:
        raw_config = FILTER_CONFIG_PATH.read_text(encoding="utf-8")
        config = json.loads(raw_config)
    except FileNotFoundError:
        return DEFAULT_FILTER_HOST
    except (OSError, json.JSONDecodeError, TypeError):
        return DEFAULT_FILTER_HOST

    configured_host = config.get("filter_host") if isinstance(config, dict) else None
    if isinstance(configured_host, str) and configured_host.strip():
        return configured_host.strip().rstrip("/")
    return DEFAULT_FILTER_HOST


_FILTER_HOST = _load_filter_host()
HEALTH_URL = f"{_FILTER_HOST}/health"
FILTER_URL = f"{_FILTER_HOST}/filter"

# Try to import requests-unixsocket for UDS support
try:
    import requests_unixsocket
    _HAS_UDS = True
except ImportError:
    _HAS_UDS = False
OPENCLAW_LOCK_PATH = Path("/tmp/openclaw-agent.lock")
AUDIT_LOG_PATH = Path("/tmp/privacy-hook-decisions.jsonl")
SESSION_ID_RE = re.compile(r"\b[a-f0-9]{8,}(?:-[a-f0-9]{4,}){1,}\b", re.IGNORECASE)
BOUNDED_READ_COMMANDS = ("sed", "cat", "rg", "head", "tail", "ls", "find", "stat")
VERIFICATION_COMMANDS = ("pytest", "unittest", "tox", "nox", "ruff", "mypy")
TRUSTED_PATH_PREFIXES = (
    str(Path.home() / ".openclaw" / "workspace") + "/",
    str(Path.home() / ".openclaw") + "/",
    str(Path.home() / ".codex" / "skills") + "/",
    str(Path.home() / ".codex" / "plugins" / "cache") + "/",
    str(REPO_ROOT) + "/",
)
HIGH_RISK_ENTITY_GROUPS = {"secret", "account_number"}
NON_SENSITIVE_ENTITY_GROUPS = {"private_date"}

# CRUD classification sets for pre-bash gate
# "read" commands output data that Claude sees → must be scanned
# "write"/"execute" commands don't expose pre-existing data via stdout → skip scan
_CRUD_READ_COMMANDS = frozenset({
    "cat", "head", "tail", "grep", "rg", "ag", "awk",
    "jq", "less", "more", "xxd", "strings", "file",
    "wc", "nl", "paste", "comm", "join",
    "diff", "cut", "sort", "uniq", "curl", "wget",
    "base64", "base32", "od", "hexdump", "openssl", "xargs", "tar", "zip",
    "gzip", "bzip2", "xz", "zstd", "dd",
    "bat", "fd", "tac", "fold", "pr",
    "env", "printenv",
})
_CRUD_WRITE_COMMANDS = frozenset({
    "touch", "mkdir", "rmdir", "rm", "unlink", "mv", "cp",
    "tee", "chmod", "chown", "ln", "install",
    "pip", "pip3", "npm", "yarn", "pnpm", "poetry",
    "apt", "apt-get", "brew",
    "cargo", "go",
    "docker", "podman",
    "git",
    "make", "cmake",
    "kill", "pkill", "sleep",
    "export", "unset", "source",
    "mkdir",
})
_CRUD_EXECUTE_COMMANDS = frozenset({
    "python", "python3", "node", "ruby", "perl", "php",
    "pytest", "unittest", "tox", "nox",
    "ruff", "mypy", "flake8", "black", "isort",
    "npm", "npx", "node",
    "bash", "sh", "zsh",
    "uvicorn", "gunicorn", "flask",
    "systemctl", "service",
})
OPENCLAW_COMMANDS = (
    ("openclaw", "agent"),
    ("openclaw", "doctor"),
    ("openclaw", "gateway"),
    ("openclaw", "sessions"),
)

OPENCLAW_BIN = shutil.which("openclaw") or "openclaw"
OPENCLAW_DEFAULT = LocalAgentConfig(
    command=[OPENCLAW_BIN, "agent", "--agent", "main"],
    message_flag="--message",
    use_json=True,
    timeout=120,
)
AGENT_CONFIG_PATH = Path.home() / ".config" / "privacy-filter" / "agent.json"

FilterScanResult = FilterScanResponse
PolicyDecision = PolicyDecisionResponse


def audit_decision(
    source: str,
    decision: PolicyDecision,
    *,
    command: str = "",
    metadata: dict[str, Any] | None = None,
) -> None:
    meta = metadata or {}
    meta["degraded"] = decision.degraded
    meta["risk_level"] = (
        decision.risk_level.value
        if isinstance(decision.risk_level, RiskLevel)
        else decision.risk_level
    )
    entry = AuditEntry(
        timestamp=time.time(),
        source=source,
        action=decision.action,
        matched_policy=decision.matched_policy,
        reason=decision.reason,
        command=command,
        metadata=meta,
    )
    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(
            json.dumps(entry.model_dump(mode="json"), ensure_ascii=True) + "\n"
        )


def ensure_server() -> bool:
    """Check that the remote privacy filter service is reachable."""
    try:
        requests.get(HEALTH_URL, timeout=5).raise_for_status()
        return True
    except Exception:
        return False


def scan_text(text: str, *, mask: str = "[REDACTED]") -> FilterScanResult:
    payload = {"text": text, "mask_char": mask}
    try:
        response = requests.post(
            FILTER_URL,
            json=payload,
            timeout=30,
        )
        response.raise_for_status()
        return FilterScanResult.model_validate(response.json())
    except requests.RequestException:
        if not ensure_server():
            raise
        response = requests.post(
            FILTER_URL,
            json=payload,
            timeout=30,
        )
        response.raise_for_status()
        return FilterScanResult.model_validate(response.json())


def should_skip_prompt_scan(prompt: str) -> bool:
    stripped = prompt.strip()
    lowered = stripped.lower()

    resume_markers = (
        lowered.startswith("resume "),
        lowered.startswith("/resume "),
        lowered.startswith("codex resume "),
        "resume session" in lowered,
    )
    if not any(resume_markers):
        return False

    if not (SESSION_ID_RE.search(stripped) or "session id" in lowered):
        return False

    # Reject prompts with shell operators or suspicious content after the
    # session ID — prevents injection like "resume <id> && cat .env".
    if any(op in stripped for op in ("&&", "||", ";", "|", ">", "<")):
        return False

    return True


def is_openclaw_control_command(command: str) -> bool:
    parts = tuple(_normalized_command_tokens(command)[:2])
    if parts in OPENCLAW_COMMANDS:
        return True
    stripped = command.strip()
    return "ps -ef" in stripped and any(
        token in stripped for token in ("openclaw", "ollama", "node")
    )


def _tokenize_command(command: str) -> list[str]:
    try:
        return shlex.split(command)
    except ValueError:
        return command.strip().split()


def _token_basename(token: str) -> str:
    return Path(token).name


_LEADING_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_WRAPPERS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh"})
_PRIVILEGE_WRAPPERS = frozenset({"sudo", "doas", "runuser", "su", "chroot", "setpriv"})
_SUDO_VALUE_OPTIONS = frozenset({
    "-u", "--user",
    "-g", "--group",
    "-h", "--host",
    "-p", "--prompt",
    "-C", "--close-from",
    "-T", "--command-timeout",
    "-D", "--chdir",
})
_DOAS_VALUE_OPTIONS = frozenset({"-u", "-C"})
_RUNUSER_VALUE_OPTIONS = frozenset({"-u", "--user", "-g", "--group", "-G", "--supp-group", "-s", "--shell"})
_SU_VALUE_OPTIONS = frozenset({"-s", "--shell", "-P", "--pty", "-g", "--group", "-G", "--supp-group"})
_CHROOT_VALUE_OPTIONS = frozenset({"--userspec", "--groups"})
_SETPRIV_VALUE_OPTIONS = frozenset({
    "--reuid", "--regid", "--ruid", "--euid", "--rgid", "--egid",
    "--groups", "--inh-caps", "--ambient-caps",
    "--bounding-set", "--securebits", "--selinux-label", "--apparmor-profile",
})
_SETPRIV_BOOLEAN_OPTIONS = frozenset({"--clear-groups", "--keep-groups", "--init-groups", "--no-new-privs"})
_MAX_SURFACE_DEPTH = 6


@dataclass(frozen=True)
class _ExecutionModifierSpec:
    value_options: frozenset[str] = field(default_factory=frozenset)
    boolean_options: frozenset[str] = field(default_factory=frozenset)
    value_prefixes: tuple[str, ...] = ()
    boolean_prefixes: tuple[str, ...] = ()
    command_value_options: frozenset[str] = field(default_factory=frozenset)
    command_value_prefixes: tuple[str, ...] = ()
    shell_command_options: frozenset[str] = field(default_factory=frozenset)
    no_command_options: frozenset[str] = field(default_factory=frozenset)
    positional_before_command: int = 0


_EXECUTION_MODIFIER_SPECS: dict[str, _ExecutionModifierSpec] = {
    "timeout": _ExecutionModifierSpec(
        value_options=frozenset({"-k", "--kill-after", "-s", "--signal"}),
        value_prefixes=("-k", "-s", "--kill-after=", "--signal="),
        boolean_options=frozenset({"-f", "--foreground", "-p", "--preserve-status", "-v", "--verbose"}),
        positional_before_command=1,
    ),
    "nice": _ExecutionModifierSpec(
        value_options=frozenset({"-n", "--adjustment"}),
        value_prefixes=("-n", "--adjustment="),
    ),
    "stdbuf": _ExecutionModifierSpec(
        value_prefixes=("-i", "-o", "-e", "--input=", "--output=", "--error="),
    ),
    "nohup": _ExecutionModifierSpec(),
    "command": _ExecutionModifierSpec(
        boolean_options=frozenset({"-p"}),
        no_command_options=frozenset({"-v", "-V"}),
    ),
    "exec": _ExecutionModifierSpec(
        value_options=frozenset({"-a"}),
        boolean_options=frozenset({"-c", "-l"}),
    ),
    "time": _ExecutionModifierSpec(
        value_options=frozenset({"-f", "--format", "-o", "--output"}),
        value_prefixes=("--format=", "--output="),
        boolean_options=frozenset({"-p", "-v"}),
    ),
    "setsid": _ExecutionModifierSpec(
        boolean_options=frozenset({"-c", "--ctty", "-f", "--fork", "-w", "--wait"}),
    ),
    "flock": _ExecutionModifierSpec(
        value_options=frozenset({"-E", "--conflict-exit-code", "-w", "--wait", "--timeout"}),
        value_prefixes=("-E", "-w", "--conflict-exit-code=", "--wait=", "--timeout="),
        boolean_options=frozenset({
            "-e", "-x", "--exclusive", "-s", "--shared", "-n", "--nonblock",
            "-u", "--unlock", "-o", "--close", "-F", "--no-fork", "--verbose",
        }),
        shell_command_options=frozenset({"-c", "--command"}),
        positional_before_command=1,
    ),
    "taskset": _ExecutionModifierSpec(
        boolean_options=frozenset({"-a", "--all-tasks", "-c", "--cpu-list"}),
        no_command_options=frozenset({"-p", "--pid"}),
        positional_before_command=1,
    ),
    "numactl": _ExecutionModifierSpec(
        value_options=frozenset({
            "-C", "--physcpubind", "-N", "--cpunodebind", "-m", "--membind",
            "-i", "--interleave", "-p", "--preferred", "-P", "--preferred-many",
            "--weighted-interleave", "--preferred-many",
        }),
        value_prefixes=(
            "-C", "-N", "-m", "-i", "-p", "-P",
            "--physcpubind=", "--cpunodebind=", "--membind=", "--interleave=",
            "--preferred=", "--preferred-many=", "--weighted-interleave=",
        ),
        boolean_options=frozenset({"-l", "--localalloc", "-b", "--balancing", "--all", "--strict"}),
        no_command_options=frozenset({"-s", "--show", "-H", "--hardware"}),
    ),
    "daemonize": _ExecutionModifierSpec(
        value_options=frozenset({
            "-a", "--append", "-c", "--chdir", "-e", "--errlog", "-o", "--output",
            "-p", "--pidfile", "-l", "--lockfile", "-u", "--user", "-E", "--env",
        }),
        value_prefixes=(
            "-a", "-c", "-e", "-o", "-p", "-l", "-u", "-E",
            "--append=", "--chdir=", "--errlog=", "--output=", "--pidfile=",
            "--lockfile=", "--user=", "--env=",
        ),
        boolean_options=frozenset({"-v", "--verbose", "-h", "--help"}),
    ),
    "start-stop-daemon": _ExecutionModifierSpec(
        value_options=frozenset({
            "--pidfile", "--name", "--user", "--group", "--chuid", "--chroot",
            "--chdir", "--nicelevel", "--iosched", "--procsched", "--retry",
            "--umask", "--output", "--make-pidfile", "-p", "-n", "-u", "-g",
            "-c", "-r", "-d", "-N", "-I", "-P", "-R", "-k", "-O", "-m",
        }),
        value_prefixes=(
            "--pidfile=", "--name=", "--user=", "--group=", "--chuid=",
            "--chroot=", "--chdir=", "--nicelevel=", "--iosched=",
            "--procsched=", "--retry=", "--umask=", "--output=",
        ),
        boolean_options=frozenset({
            "--start", "--background", "--notify-await", "--remove-pidfile",
            "--verbose", "--quiet", "--oknodo", "--test", "--help",
            "-S", "-b", "-v", "-q", "-o", "-t",
        }),
        command_value_options=frozenset({"--exec", "-x"}),
        command_value_prefixes=("--exec=", "-x"),
        no_command_options=frozenset({"--stop", "--status", "--version", "-K", "-T", "-V"}),
    ),
    "envdir": _ExecutionModifierSpec(positional_before_command=1),
    "setuidgid": _ExecutionModifierSpec(positional_before_command=1),
    "envuidgid": _ExecutionModifierSpec(positional_before_command=1),
    "softlimit": _ExecutionModifierSpec(
        value_options=frozenset({
            "-m", "-d", "-s", "-l", "-a", "-o", "-p", "-f", "-c", "-r", "-t",
        }),
        value_prefixes=("-m", "-d", "-s", "-l", "-a", "-o", "-p", "-f", "-c", "-r", "-t"),
    ),
    "chpst": _ExecutionModifierSpec(
        value_options=frozenset({
            "-u", "-U", "-e", "-/", "-n", "-l", "-L", "-m", "-d", "-o", "-p", "-f", "-c", "-r", "-t", "-b",
        }),
        value_prefixes=("-u", "-U", "-e", "-/", "-n", "-l", "-L", "-m", "-d", "-o", "-p", "-f", "-c", "-r", "-t", "-b"),
        boolean_options=frozenset({"-P", "-0", "-1", "-2"}),
    ),
    "s6-setuidgid": _ExecutionModifierSpec(positional_before_command=1),
    "s6-envdir": _ExecutionModifierSpec(
        boolean_options=frozenset({"-i", "-I", "-n", "-f"}),
        positional_before_command=1,
    ),
    "setlock": _ExecutionModifierSpec(
        boolean_options=frozenset({"-n", "-N", "-x", "-X"}),
        positional_before_command=1,
    ),
    "pgrphack": _ExecutionModifierSpec(),
    "systemd-run": _ExecutionModifierSpec(
        value_options=frozenset({
            "--unit", "--property", "-p", "--description", "--slice", "--slice-inherit",
            "--service-type", "--uid", "--gid", "--nice", "--working-directory",
            "--same-dir", "--machine", "--host", "--setenv", "-E", "--timer-property",
            "--on-active", "--on-boot", "--on-startup", "--on-unit-active",
            "--on-unit-inactive", "--on-calendar", "--path-property", "--socket-property",
            "--pty-late", "--collect", "--expand-environment",
        }),
        value_prefixes=(
            "--unit=", "--property=", "-p", "--description=", "--slice=",
            "--slice-inherit=", "--service-type=", "--uid=", "--gid=", "--nice=",
            "--working-directory=", "--same-dir=", "--machine=", "--host=",
            "--setenv=", "-E", "--timer-property=", "--on-active=", "--on-boot=",
            "--on-startup=", "--on-unit-active=", "--on-unit-inactive=",
            "--on-calendar=", "--path-property=", "--socket-property=",
            "--pty-late=", "--collect=", "--expand-environment=",
        ),
        boolean_options=frozenset({
            "--scope", "--user", "--system", "--send-sighup", "--remain-after-exit",
            "--no-block", "--wait", "--pipe", "--pty", "-t", "-q", "--quiet",
            "-G", "--collect", "--shell",
        }),
        no_command_options=frozenset({"--help", "-h", "--version"}),
    ),
}
_EXECUTION_MODIFIERS = frozenset(_EXECUTION_MODIFIER_SPECS)


def _command_from_tokens(tokens: list[str]) -> str:
    return shlex.join(tokens)


def _strip_leading_assignments(tokens: list[str]) -> list[str]:
    i = 0
    while i < len(tokens) and _LEADING_ASSIGNMENT_RE.match(tokens[i]):
        i += 1
    return tokens[i:]


def _env_split_command(tokens: list[str]) -> str | None:
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            return _command_from_tokens(tokens[i + 1:]) if i + 1 < len(tokens) else None
        if tok in {"-i", "-", "--ignore-environment", "-0", "--null"}:
            i += 1
            continue
        if tok in {"-S", "--split-string"} and i + 1 < len(tokens):
            suffix = f" {_command_from_tokens(tokens[i + 2:])}" if i + 2 < len(tokens) else ""
            return f"{tokens[i + 1]}{suffix}"
        if tok.startswith("--split-string="):
            suffix = f" {_command_from_tokens(tokens[i + 1:])}" if i + 1 < len(tokens) else ""
            return f"{tok.split('=', 1)[1]}{suffix}"
        if tok.startswith("-S") and len(tok) > 2:
            suffix = f" {_command_from_tokens(tokens[i + 1:])}" if i + 1 < len(tokens) else ""
            return f"{tok[2:]}{suffix}"
        if tok in {"-u", "--unset", "-C", "--chdir"}:
            i += 2
            continue
        if tok.startswith("--unset=") or tok.startswith("--chdir="):
            i += 1
            continue
        if tok.startswith("-u") and len(tok) > 2:
            i += 1
            continue
        if _LEADING_ASSIGNMENT_RE.match(tok):
            i += 1
            continue
        return _command_from_tokens(tokens[i:])
    return None


def _shell_wrapped_command(tokens: list[str]) -> str | None:
    if not tokens or _token_basename(tokens[0]) not in _SHELL_WRAPPERS:
        return None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            i += 1
            continue
        if tok.startswith("-") and "c" in tok[1:] and i + 1 < len(tokens):
            return tokens[i + 1]
        i += 1
    return None


def _privilege_wrapped_command(tokens: list[str]) -> str | None:
    if not tokens or _token_basename(tokens[0]) not in _PRIVILEGE_WRAPPERS:
        return None

    wrapper = _token_basename(tokens[0])
    if wrapper in {"su", "runuser"}:
        for i, tok in enumerate(tokens[1:], start=1):
            if tok in {"-c", "--command"} and i + 1 < len(tokens):
                return tokens[i + 1]
            if tok.startswith("--command="):
                return tok.split("=", 1)[1]

    if wrapper == "chroot":
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok == "--":
                i += 1
                break
            if tok in _CHROOT_VALUE_OPTIONS:
                i += 2
                continue
            if any(tok.startswith(f"{opt}=") for opt in _CHROOT_VALUE_OPTIONS):
                i += 1
                continue
            if tok.startswith("-") and tok != "-":
                i += 1
                continue
            i += 1  # NEWROOT
            break
        command_tokens = _strip_leading_assignments(tokens[i:])
        return _command_from_tokens(command_tokens) if command_tokens else None

    if wrapper == "sudo":
        value_options = _SUDO_VALUE_OPTIONS
    elif wrapper == "doas":
        value_options = _DOAS_VALUE_OPTIONS
    elif wrapper == "runuser":
        value_options = _RUNUSER_VALUE_OPTIONS
    elif wrapper == "setpriv":
        value_options = _SETPRIV_VALUE_OPTIONS
    else:
        value_options = _SU_VALUE_OPTIONS

    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            i += 1
            break
        if tok in value_options:
            i += 2
            continue
        if any(tok.startswith(f"{opt}=") for opt in value_options if opt.startswith("--")):
            i += 1
            continue
        if wrapper == "setpriv" and tok in _SETPRIV_BOOLEAN_OPTIONS:
            i += 1
            continue
        if wrapper in {"su", "runuser"} and not tok.startswith("-"):
            i += 1  # user name
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        break

    command_tokens = _strip_leading_assignments(tokens[i:])
    return _command_from_tokens(command_tokens) if command_tokens else None


def _execution_modifier_command(tokens: list[str]) -> str | None:
    if not tokens or _token_basename(tokens[0]) not in _EXECUTION_MODIFIERS:
        return None

    wrapper = _token_basename(tokens[0])
    spec = _EXECUTION_MODIFIER_SPECS[wrapper]
    i = 1
    command_from_option: list[str] | None = None

    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            i += 1
            if command_from_option:
                return _command_from_tokens(command_from_option + tokens[i:])
            break
        if tok in spec.no_command_options:
            return None
        if tok in spec.command_value_options and i + 1 < len(tokens):
            command_from_option = [tokens[i + 1]]
            i += 2
            continue
        command_value_option = next(
            (opt for opt in spec.command_value_options if opt.startswith("--") and tok.startswith(f"{opt}=")),
            None,
        )
        if command_value_option:
            command_from_option = [tok.split("=", 1)[1]]
            i += 1
            continue
        command_value_prefix = next(
            (prefix for prefix in spec.command_value_prefixes if tok.startswith(prefix) and tok != prefix),
            None,
        )
        if command_value_prefix:
            command_from_option = [tok[len(command_value_prefix):]]
            i += 1
            continue
        if tok in spec.shell_command_options and i + 1 < len(tokens):
            return tokens[i + 1]
        if any(tok.startswith(f"{opt}=") for opt in spec.shell_command_options if opt.startswith("--")):
            return tok.split("=", 1)[1]
        if tok in spec.value_options:
            i += 2
            continue
        if any(tok.startswith(f"{opt}=") for opt in spec.value_options if opt.startswith("--")):
            i += 1
            continue
        if any(tok.startswith(prefix) and tok != prefix for prefix in spec.value_prefixes):
            i += 1
            continue
        if tok in spec.boolean_options:
            i += 1
            continue
        if any(tok.startswith(prefix) and tok != prefix for prefix in spec.boolean_prefixes):
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        break

    if command_from_option:
        return _command_from_tokens(command_from_option + tokens[i:])

    i += spec.positional_before_command

    command_tokens = _strip_leading_assignments(tokens[i:])
    return _command_from_tokens(command_tokens) if command_tokens else None


def _fallback_surfaces_at_depth_limit(command: str) -> list[str]:
    surfaces = [command]
    for part in _split_compound_command(command):
        tokens = _tokenize_command(part)
        for i, tok in enumerate(tokens):
            if _token_basename(tok) in _CRUD_READ_COMMANDS:
                surfaces.append(_command_from_tokens(tokens[i:]))
                break
    return surfaces


def expand_execution_surfaces(command: str, *, _depth: int = 0) -> list[str]:
    """Expand wrappers/env/assignments/shell compounds into executable commands.

    The result is a conservative model of commands that can expose output to
    the agent. It is not a full shell parser; it normalizes common execution
    surfaces before command-specific policy checks.
    """
    if _depth >= _MAX_SURFACE_DEPTH:
        return _fallback_surfaces_at_depth_limit(command)

    surfaces: list[str] = []
    wrappers = {
        item.strip()
        for item in os.environ.get("PRIVACY_COMMAND_WRAPPERS", "").split(",")
        if item.strip()
    }

    for part in _split_compound_command(command):
        tokens = _tokenize_command(part)
        if not tokens:
            continue

        while tokens and _token_basename(tokens[0]) in wrappers:
            tokens = tokens[1:]

        tokens = _strip_leading_assignments(tokens)
        if not tokens:
            continue

        if _token_basename(tokens[0]) == "env":
            env_command = _env_split_command(tokens)
            if env_command:
                surfaces.extend(expand_execution_surfaces(env_command, _depth=_depth + 1))
            continue

        shell_command = _shell_wrapped_command(tokens)
        if shell_command:
            surfaces.extend(expand_execution_surfaces(shell_command, _depth=_depth + 1))
            continue

        privilege_command = _privilege_wrapped_command(tokens)
        if privilege_command:
            surfaces.extend(expand_execution_surfaces(privilege_command, _depth=_depth + 1))
            continue

        modifier_command = _execution_modifier_command(tokens)
        if modifier_command:
            surfaces.extend(expand_execution_surfaces(modifier_command, _depth=_depth + 1))
            continue

        surfaces.append(_command_from_tokens(tokens))

    return surfaces or [command]


def _unwrap_env_tokens(tokens: list[str]) -> list[str]:
    if not tokens or _token_basename(tokens[0]) != "env":
        return _strip_leading_assignments(tokens)
    env_command = _env_split_command(tokens)
    return _normalized_command_tokens(env_command) if env_command else tokens


_SHELL_CHAIN_RE = re.compile(r"\s*(?:&&|\|\||[;|])\s*")


def _split_compound_command(command: str) -> list[str]:
    """Split a compound shell command into individual sub-commands.

    Handles: && (and-then), || (or-else), ; (sequence), | (pipe).
    Respects single and double quoted strings — operators inside quotes
    are not treated as separators.

    Returns a list of sub-command strings. For simple commands, returns
    a single-element list.
    """
    parts: list[str] = []
    current: list[str] = []
    in_single = False
    in_double = False
    i = 0
    s = command

    while i < len(s):
        ch = s[i]

        # Track quote state
        if ch == "'" and not in_double:
            in_single = not in_single
            current.append(ch)
            i += 1
        elif ch == '"' and not in_single:
            in_double = not in_double
            current.append(ch)
            i += 1
        elif ch == '\\' and i + 1 < len(s):
            current.append(ch)
            current.append(s[i + 1])
            i += 2
        elif not in_single and not in_double:
            # Check for shell operators (longest match first)
            if s[i:i+2] in ("&&", "||"):
                part = "".join(current).strip()
                if part:
                    parts.append(part)
                current = []
                i += 2
            elif ch in (";", "|"):
                part = "".join(current).strip()
                if part:
                    parts.append(part)
                current = []
                i += 1
            else:
                current.append(ch)
                i += 1
        else:
            current.append(ch)
            i += 1

    # Don't forget the last part
    part = "".join(current).strip()
    if part:
        parts.append(part)

    return parts


def _normalized_command_tokens(command: str) -> list[str]:
    tokens = _tokenize_command(command.strip())
    wrappers = {
        item.strip()
        for item in os.environ.get("PRIVACY_COMMAND_WRAPPERS", "").split(",")
        if item.strip()
    }
    while tokens and _token_basename(tokens[0]) in wrappers:
        tokens = tokens[1:]
    tokens = _unwrap_env_tokens(tokens)
    shell_command = _shell_wrapped_command(tokens)
    if shell_command:
        return _normalized_command_tokens(shell_command)
    privilege_command = _privilege_wrapped_command(tokens)
    if privilege_command:
        return _normalized_command_tokens(privilege_command)
    modifier_command = _execution_modifier_command(tokens)
    if modifier_command:
        return _normalized_command_tokens(modifier_command)
    return tokens


def _command_name(command: str) -> str:
    tokens = _normalized_command_tokens(command)
    return _token_basename(tokens[0]) if tokens else ""


def _is_bounded_read(command: str) -> bool:
    return _command_name(command) in BOUNDED_READ_COMMANDS


def _is_native_read(command: str) -> bool:
    return _command_name(command) == "read"


def _is_verification_command(command: str) -> bool:
    """Check if the command is a verification/testing command.

    For compound commands, returns True only if ALL sub-commands are verification.
    """
    sub_commands = _split_compound_command(command)
    if not sub_commands:
        return False
    return all(_is_single_verification_command(sub) for sub in sub_commands)


def _is_single_verification_command(command: str) -> bool:
    tokens = _normalized_command_tokens(command)
    if not tokens:
        return False
    cmd = _token_basename(tokens[0])
    if cmd in VERIFICATION_COMMANDS:
        return True
    # Handle `python -m pytest`, `python -m unittest`, etc.
    if cmd in ("python", "python3") and len(tokens) >= 3 and tokens[1] == "-m":
        return tokens[2] in VERIFICATION_COMMANDS
    return False


_SECRET_SEARCH_RE = re.compile(
    r"(?<![-/])\b(secrets?|tokens?|passwords?|apikeys?|api_keys?)\b",
    re.IGNORECASE,
)

# Flags for rg that consume the next token as their value (not a pattern).
_RG_VALUE_FLAGS = frozenset({
    "-e", "--regexp", "-f", "--file", "-g", "--glob", "--iglob",
    "-t", "--type", "-T", "--type-not", "--type-add", "--type-clear",
    "-m", "--max-count", "--max-depth", "--max-filesize",
    "-A", "--after-context", "-B", "--before-context", "-C", "--context",
    "-j", "--threads", "--color", "--colors", "--encoding", "-E",
    "--path-separator", "--sort", "--sortr", "-r", "--replace",
    "--field-match-separator", "--field-context-separator",
    "--pre", "--pre-glob",
})


def _extract_rg_pattern(command: str) -> str | None:
    """Extract the search PATTERN from an rg command, ignoring flags and paths.

    Returns the first positional argument (the pattern) or None if
    the command structure cannot be determined. Does NOT extract patterns
    from -e/--regexp flags (handled separately in _is_secret_search).
    """
    tokens = _normalized_command_tokens(command)
    if not tokens or tokens[0] != "rg":
        return None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            # Everything after -- is literal; next token is pattern
            return tokens[i + 1] if i + 1 < len(tokens) else None
        if tok.startswith("-"):
            # Check if this flag consumes the next token
            if tok in _RG_VALUE_FLAGS:
                i += 2  # skip flag + its value
            elif "=" in tok:
                i += 1  # --flag=value, single token
            else:
                i += 1  # boolean flag
        else:
            # First non-flag token is the pattern
            return tok
    return None


def _extract_rg_e_patterns(command: str) -> list[str]:
    """Extract patterns provided via -e/--regexp flags."""
    tokens = _normalized_command_tokens(command)
    if not tokens or tokens[0] != "rg":
        return []
    patterns = []
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-e", "--regexp") and i + 1 < len(tokens):
            patterns.append(tokens[i + 1])
            i += 2
        elif tok.startswith("-"):
            if tok in _RG_VALUE_FLAGS:
                i += 2
            elif "=" in tok:
                i += 1
            else:
                i += 1
        else:
            i += 1
    return patterns


def _is_secret_search(command: str) -> bool:
    """Check if any sub-command in the chain is an rg secret search."""
    for sub_cmd in _split_compound_command(command):
        if _is_single_secret_search(sub_cmd):
            return True
    return False


def _is_single_secret_search(command: str) -> bool:
    if _command_name(command) != "rg":
        return False
    # Check positional pattern argument
    pattern = _extract_rg_pattern(command)
    if pattern is not None and _SECRET_SEARCH_RE.search(pattern):
        return True
    # Check -e/--regexp flag values
    for e_pattern in _extract_rg_e_patterns(command):
        if _SECRET_SEARCH_RE.search(e_pattern):
            return True
    # If we couldn't extract any pattern, check conservatively
    if pattern is None and not _extract_rg_e_patterns(command):
        return bool(_SECRET_SEARCH_RE.search(command))
    return False


def _is_trusted_command_path(command: str) -> bool:
    return any(prefix in command for prefix in TRUSTED_PATH_PREFIXES)


def classify_crud_operation(command: str) -> str:
    """Classify a shell command into a CRUD category for the pre-bash gate.

    Returns one of:
      "read"    — command reads and outputs existing data (must be scanned)
      "write"   — command creates/modifies/deletes without reading to stdout
      "execute" — command runs code or a build tool (no direct data read)
      "unknown" — cannot be classified; treated conservatively as "read"

    For compound commands (&&, ||, ;, |), returns the most sensitive
    classification: read > unknown > execute > write.

    ``sed -i`` is "write" (in-place edit, output not returned to Claude).
    ``sed`` without ``-i`` is "read" (stream output is returned to Claude).
    A bare ``bash -c`` or ``python -c`` that isn't further unwrapped is "unknown".
    """
    surfaces = expand_execution_surfaces(command)
    if not surfaces:
        return "unknown"

    priority = {"read": 3, "unknown": 2, "execute": 1, "write": 0}
    best = "write"
    for surface in surfaces:
        result = _classify_single_crud(surface)
        if priority.get(result, 0) > priority.get(best, 0):
            best = result
        if best == "read":
            break
    return best


def _classify_single_crud(command: str) -> str:
    """Classify a single (non-compound) command into a CRUD category."""
    tokens = _normalized_command_tokens(command)
    if not tokens:
        return "unknown"

    cmd = _token_basename(tokens[0])

    # sed special-case: -i flag makes it an in-place write, not a read
    if cmd == "sed":
        return "write" if any(t.startswith("-i") or t == "-i" for t in tokens[1:]) else "read"

    # echo always writes (to stdout or a file); never reads existing content
    if cmd == "echo":
        return "write"

    # Scripts launched via interpreter are execute unless they look like
    # one-liner readers (handled conservatively as "unknown")
    if cmd in {"python", "python3", "node", "ruby", "perl", "php", "bash", "sh", "zsh"}:
        # _normalized_command_tokens already unwraps `bash -c "..."` one level;
        # if we're still looking at an interpreter here, it's a script invocation
        return "execute"

    if cmd in _CRUD_READ_COMMANDS:
        return "read"
    if cmd in _CRUD_WRITE_COMMANDS:
        return "write"
    if cmd in _CRUD_EXECUTE_COMMANDS:
        return "execute"

    return "unknown"


def _iter_entity_groups(scan: FilterScanResult):
    for span in scan.spans:
        entity_group = getattr(span, "entity_group", None)
        if entity_group is None and isinstance(span, dict):
            entity_group = span.get("entity_group")
        yield entity_group


def _has_high_risk_entity(scan: FilterScanResult) -> bool:
    return any(entity_group in HIGH_RISK_ENTITY_GROUPS for entity_group in _iter_entity_groups(scan))


def _has_actionable_entity(scan: FilterScanResult) -> bool:
    return any(
        entity_group and entity_group not in NON_SENSITIVE_ENTITY_GROUPS
        for entity_group in _iter_entity_groups(scan)
    )


# ---------------------------------------------------------------------------
# Prompt classification
# ---------------------------------------------------------------------------


def classify_prompt_policy(prompt: str, scan: FilterScanResult) -> PolicyDecision:
    if not scan.changed or not _has_actionable_entity(scan):
        return PolicyDecision(
            action=HookAction.ALLOW,
            matched_policy="prompt_clean",
            reason="Prompt text passed through the privacy filter unchanged.",
            risk_level=RiskLevel.NONE,
            recommended_next_action="No action needed.",
        )

    if _has_high_risk_entity(scan):
        return PolicyDecision(
            action=HookAction.HANDOFF,
            matched_policy="prompt_sensitive_content",
            reason="Prompt contains high-risk sensitive content and should stay on the local private path.",
            risk_level=RiskLevel.HIGH,
            recommended_next_action="Route to local agent.",
            user_choices=["handoff"],
            redacted_output=None,
        )

    return PolicyDecision(
        action=HookAction.REDACT,
        matched_policy="prompt_sensitive_content",
        reason="Prompt contains sensitive content that can be safely redacted.",
        risk_level=RiskLevel.LOW,
        recommended_next_action="Continue with redacted content.",
        user_choices=["allow", "redact", "handoff"],
        redacted_output=scan.redacted,
    )


def classify_prompt_filter_failure(prompt: str) -> PolicyDecision:
    return PolicyDecision(
        action=HookAction.BLOCK,
        matched_policy="prompt_filter_unavailable",
        reason="Prompt could not be scanned; blocking until the privacy filter is restored.",
        degraded=True,
        risk_level=RiskLevel.HIGH,
        recommended_next_action="Restart the privacy filter service and retry.",
        user_choices=None,
    )


# ---------------------------------------------------------------------------
# Bash classification
# ---------------------------------------------------------------------------


def classify_bash_policy(
    command: str, content: str, scan: FilterScanResult
) -> PolicyDecision:
    if is_openclaw_control_command(command):
        return PolicyDecision(
            action=HookAction.ALLOW,
            matched_policy="openclaw_control_output",
            reason="Trusted OpenClaw control output is allowed as-is.",
            risk_level=RiskLevel.NONE,
            recommended_next_action="No action needed.",
        )

    if not scan.changed or not _has_actionable_entity(scan):
        return PolicyDecision(
            action=HookAction.ALLOW,
            matched_policy="no_sensitive_change",
            reason="Bash output passed through the privacy filter unchanged.",
            risk_level=RiskLevel.NONE,
            recommended_next_action="No action needed.",
        )

    # Trusted agent paths (skills, openclaw workspace, privacy-filter itself) are allowed
    # intact — the agent reads its own documentation and config, not live user data.
    # This check runs before high-risk entity detection so example PII in skill docs
    # does not trigger redaction or handoff.
    if (_is_bounded_read(command) or _is_native_read(command)) and _is_trusted_command_path(command):
        return PolicyDecision(
            action=HookAction.ALLOW,
            matched_policy="trusted_code_read",
            reason="Bounded read from trusted agent path — allowed without redaction.",
            risk_level=RiskLevel.NONE,
            recommended_next_action="No action needed.",
        )

    if _is_secret_search(command):
        return PolicyDecision(
            action=HookAction.HANDOFF,
            matched_policy="secret_search",
            reason="Secret-oriented extraction should stay on the local private path.",
            risk_level=RiskLevel.HIGH,
            recommended_next_action="Route to local agent.",
            user_choices=["handoff"],
        )

    if _has_high_risk_entity(scan):
        return PolicyDecision(
            action=HookAction.HANDOFF,
            matched_policy="high_risk_entities",
            reason="Detected high-risk sensitive entities in Bash output.",
            risk_level=RiskLevel.HIGH,
            recommended_next_action="Route to local agent.",
            user_choices=["handoff"],
        )

    if _is_verification_command(command):
        return PolicyDecision(
            action=HookAction.REDACT,
            matched_policy="verification_output",
            reason="Verification output stays useful after automatic redaction.",
            risk_level=RiskLevel.LOW,
            recommended_next_action="Continue with redacted content.",
            redacted_output=scan.redacted,
        )

    if _is_bounded_read(command):
        # Only hand off bounded reads if they contain HIGH-risk entities.
        # LOW-risk entities (emails, names) should be redacted.
        if _has_high_risk_entity(scan):
            return PolicyDecision(
                action=HookAction.HANDOFF,
                matched_policy="bounded_source_inspection",
                reason="Untrusted bounded source inspection with high-risk entities should stay on the local private path.",
                risk_level=RiskLevel.HIGH,
                recommended_next_action="Route to local agent.",
            )
        else:
            # Bounded reads with only LOW-risk sensitive content can be redacted
            return PolicyDecision(
                action=HookAction.REDACT,
                matched_policy="bounded_source_inspection",
                reason="Bounded source remains useful after automatic redaction of low-risk content.",
                risk_level=RiskLevel.LOW,
                recommended_next_action="Continue with redacted content.",
                redacted_output=scan.redacted,
            )

    return PolicyDecision(
        action=HookAction.REDACT,
        matched_policy="default_redaction",
        reason="Bash output remains useful after automatic redaction.",
        risk_level=RiskLevel.LOW,
        recommended_next_action="Continue with redacted content.",
        redacted_output=scan.redacted,
    )


def classify_bash_filter_failure(command: str) -> PolicyDecision:
    if is_openclaw_control_command(command):
        return PolicyDecision(
            action=HookAction.ALLOW,
            matched_policy="openclaw_control_output",
            reason="Trusted OpenClaw control output bypasses privacy scanning.",
            risk_level=RiskLevel.NONE,
            recommended_next_action="No action needed.",
            degraded=False,
        )

    if _is_verification_command(command):
        return PolicyDecision(
            action=HookAction.ALLOW,
            matched_policy="degraded_verification_output",
            reason="Verification output is allowed while the filter service is degraded.",
            risk_level=RiskLevel.NONE,
            recommended_next_action="No action needed.",
            degraded=False,
        )

    if _is_bounded_read(command) and _is_trusted_command_path(command):
        return PolicyDecision(
            action=HookAction.ALLOW,
            matched_policy="degraded_trusted_source",
            reason="Trusted bounded source inspection is allowed while the filter service is degraded.",
            risk_level=RiskLevel.NONE,
            recommended_next_action="No action needed.",
            degraded=False,
        )

    return PolicyDecision(
        action=HookAction.BLOCK,
        matched_policy="bash_filter_unavailable",
        reason="Bash output could not be scanned; blocking until the privacy filter is restored.",
        degraded=True,
        risk_level=RiskLevel.HIGH,
        recommended_next_action="Restart the privacy filter service and retry.",
        user_choices=None,
    )


# ---------------------------------------------------------------------------
# Handoff message helpers
# ---------------------------------------------------------------------------


def build_handoff_message(
    *, source: str, command: str, content: str, reason: str
) -> str:
    return "\n".join(
        [
            "A2A Request:",
            f"Task: Process sensitive {source} locally and return only what is needed to continue the current coding task.",
            f"Needed context: The current workflow classified this payload as {reason}",
            f"Sensitive fields: Full raw {source} content follows.",
            "Allowed return: concise answer, minimal evidence, and any withheld-details note that matters.",
            "Output shape: short summary, actionable details, withheld note if applicable.",
            "",
            f"Command: {command or '(none)'}",
            f"Raw {source} content:",
            content,
        ]
    )


def _extract_openclaw_text(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    if isinstance(payload, list):
        parts = [_extract_openclaw_text(item) for item in payload]
        return "\n".join(part for part in parts if part)
    if isinstance(payload, dict):
        payloads = payload.get("payloads")
        if payloads:
            return _extract_openclaw_text(payloads)
        for key in (
            "reply",
            "message",
            "output",
            "content",
            "text",
            "response",
            "result",
        ):
            value = payload.get(key)
            if value:
                return _extract_openclaw_text(value)
        return json.dumps(payload, ensure_ascii=True)
    return str(payload)


def format_prompt_handoff_message() -> str:
    return "[PII GUARD] Prompt was automatically handed to the local OpenClaw agent."


# ---------------------------------------------------------------------------
# Local agent config / routing
# ---------------------------------------------------------------------------


def load_local_agent_config() -> LocalAgentConfig:
    try:
        raw = AGENT_CONFIG_PATH.read_text(encoding="utf-8")
        data = json.loads(raw)
        return LocalAgentConfig(**data)
    except (FileNotFoundError, json.JSONDecodeError, Exception):
        return OPENCLAW_DEFAULT


def _resolve_agent_command(command: list[str]) -> list[str]:
    if not command:
        return command

    executable = command[0]
    if Path(executable).name != "openclaw":
        return command

    discovered = shutil.which("openclaw")
    if discovered:
        return [discovered, *command[1:]]

    return command


def _is_openclaw_invocation(command: list[str]) -> bool:
    return bool(command) and Path(command[0]).name == "openclaw"


def _run_local_agent_subprocess(
    cmd: list[str], *, run_timeout: int, use_lock: bool
) -> subprocess.CompletedProcess[str]:
    if not use_lock:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=run_timeout, check=False
        )

    with OPENCLAW_LOCK_PATH.open("w", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=run_timeout, check=False
        )


def route_to_local_agent(config: LocalAgentConfig, request: HandoffRequest) -> str:
    message = build_handoff_message(
        source=request.source,
        command=request.command,
        content=request.content,
        reason=request.reason,
    )

    cmd = _resolve_agent_command(list(config.command))
    if config.use_json and "--json" not in cmd:
        cmd.append("--json")
    if _is_openclaw_invocation(cmd) and "--timeout" not in cmd:
        cmd.extend(["--timeout", str(config.timeout)])
    cmd.extend([config.message_flag, message])
    is_openclaw = _is_openclaw_invocation(cmd)
    run_timeout = config.timeout + 15 if is_openclaw else config.timeout

    try:
        proc = _run_local_agent_subprocess(
            cmd, run_timeout=run_timeout, use_lock=is_openclaw
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Local agent timed out after {run_timeout}s"
        ) from exc

    if proc.returncode != 0:
        stderr = proc.stderr.strip()
        detail = f": {stderr}" if stderr else ""
        raise RuntimeError(f"Local agent failed with exit code {proc.returncode}{detail}")

    stdout = proc.stdout.strip()

    if not stdout:
        time.sleep(0.25)
        try:
            proc = _run_local_agent_subprocess(
                cmd, run_timeout=run_timeout, use_lock=is_openclaw
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"Local agent timed out on retry after {run_timeout}s"
            ) from exc

        if proc.returncode != 0:
            stderr = proc.stderr.strip()
            detail = f": {stderr}" if stderr else ""
            raise RuntimeError(f"Local agent failed on retry with exit code {proc.returncode}{detail}")

        stdout = proc.stdout.strip()
        if not stdout:
            raise RuntimeError("Local agent returned empty output after retry")

    try:
        parsed = json.loads(stdout)
        return _extract_openclaw_text(parsed)
    except json.JSONDecodeError:
        return stdout


def route_to_openclaw(
    *, source: str, command: str, content: str, reason: str
) -> str:
    request = HandoffRequest(
        source=source, command=command, content=content, reason=reason
    )
    return route_to_local_agent(OPENCLAW_DEFAULT, request)


# ---------------------------------------------------------------------------
# Payload shaping
# ---------------------------------------------------------------------------

_SECTION_LABELS = {
    "summary": "summary",
    "actionable": "actionable",
    "answer": "actionable",
    "result": "actionable",
    "withheld": "withheld",
    "omitted": "withheld",
    "note": "withheld",
}


def shape_return_payload(raw_text: str) -> MinimalSafeResult:
    if not raw_text or not raw_text.strip():
        return MinimalSafeResult(
            summary="No response from local agent.",
            actionable=None,
            withheld=None,
        )

    sections: dict[str, list[str]] = {}
    current_section: str | None = None

    for line in raw_text.splitlines():
        stripped = line.strip()
        matched = False
        for label, field in _SECTION_LABELS.items():
            if stripped.lower().startswith(label + ":"):
                current_section = field
                remainder = stripped[len(label) + 1 :].strip()
                sections.setdefault(current_section, [])
                if remainder:
                    sections[current_section].append(remainder)
                matched = True
                break
        if not matched and current_section is not None:
            sections[current_section].append(line)

    if not sections:
        return MinimalSafeResult(
            summary=raw_text.strip(),
            actionable=None,
            withheld=None,
        )

    def _join(key: str) -> str | None:
        lines = sections.get(key)
        if not lines:
            return None
        return "\n".join(lines).strip() or None

    summary = _join("summary")
    if not summary:
        summary = raw_text.strip().split("\n")[0]

    return MinimalSafeResult(
        summary=summary,
        actionable=_join("actionable"),
        withheld=_join("withheld"),
    )
