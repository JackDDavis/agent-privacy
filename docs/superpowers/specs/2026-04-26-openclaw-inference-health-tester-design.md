# OpenClaw Inference Health Tester Design

## Goal

Create a reusable workspace-level Python CLI that verifies the real operational state of OpenClaw and its remote inference endpoint, with enough detail to distinguish gateway, auth, agent configuration, model availability, and direct inference failures.

## Scope

The tool is intended for two use cases:

1. Ad hoc local diagnostics run directly from the terminal.
2. Reusable invocation from skills or other agent tooling that need a machine-readable health result.

The initial version will live in a shared workspace tooling directory rather than under `.codex` or inside a project repository. It is a diagnostic utility, not part of any application codebase.

## Location

- Primary script: `/home/jack/agent-tools/openclaw/openclaw_healthcheck.py`
- Optional helper modules or supporting docs may live alongside it in `/home/jack/agent-tools/openclaw/`

## Design Summary

Build a single Python CLI that orchestrates a fixed suite of health checks. The CLI will use subprocess calls for OpenClaw-native checks and direct HTTP requests for the remote inference endpoint. Each check reports a structured result with status, evidence, and likely failure attribution.

The script must support both human-readable terminal output and JSON output so it can be used manually or embedded inside future skills.

## Inputs

The CLI will accept:

- `--endpoint-url`: remote inference base URL or full endpoint URL
- `--model`: expected model identifier
- `--agent`: OpenClaw agent name, default `main`
- `--auth-header`: optional full HTTP auth header value
- `--api-key-env`: optional environment variable name containing a bearer token or API key
- `--timeout`: per-check timeout in seconds
- `--json`: emit machine-readable JSON only
- `--skip-a2a`: skip the local OpenClaw handoff test
- `--skip-doctor`: skip `openclaw doctor` if a faster run is needed

The script should also allow reasonable defaults from environment variables so it can be invoked by skills without repeating configuration on every call.

## Checks

The suite will run these checks in order:

1. CLI availability
   - Verify `openclaw` is installed and callable.
   - Failure here blocks all OpenClaw-specific checks.

2. Gateway health
   - Run `openclaw gateway call health`.
   - Capture stdout, stderr, exit code, and timeout outcome.

3. Doctor summary
   - Run `openclaw doctor`.
   - Extract high-signal warnings such as auth profile issues, unsupported Node versions, and gateway runtime problems.

4. Agent/session visibility
   - Run `openclaw sessions --agent <agent>`.
   - Confirm the target agent exists and whether session state is present.

5. Auth profile presence
   - Inspect the expected auth profile file under `~/.openclaw/agents/<agent>/agent/auth-profiles.json`.
   - Report missing file, unreadable file, or missing expected provider entries.

6. Endpoint reachability
   - Probe the remote inference endpoint over HTTP.
   - Distinguish DNS, connect, timeout, TLS, and HTTP status failures.

7. Server state
   - Probe `/api/ps` on the inference host after endpoint reachability succeeds.
   - Detect whether any model is loaded, whether the expected model is loaded, how much of the model is resident in VRAM, and whether the configured context length looks unnecessarily large.
   - Emit `warn` rather than `fail` for cold-start or partial-GPU conditions so the tool can distinguish performance risks from hard outages.

8. Model availability
   - Use the most direct supported endpoint available for the configured service to determine whether the target model exists.
   - If a provider-specific listing endpoint is not available, fall back to inference-based detection and mark the result as inferred.

9. Direct inference round-trip
   - Send a minimal test request directly to the remote endpoint.
   - Validate that a syntactically valid response is returned and that it references the expected model when possible.

10. Local A2A handoff
   - Invoke `openclaw agent --agent <agent> --local -m "A2A Request: ..."` with a minimal non-sensitive payload.
   - Confirm whether the request returns a usable response, exits silently, times out, or fails with a specific runtime error.

## Output Contract

The script will produce:

- Overall status: `pass` or `fail`
- Per-check results with:
  - `name`
  - `status`: `pass`, `fail`, `warn`, `skip`
  - `summary`
  - `evidence`
  - `duration_ms`
- Root-cause hints grouped into:
  - `gateway`
  - `auth`
  - `agent_config`
  - `endpoint`
  - `server`
  - `model`
  - `a2a`

Human-readable mode should print a compact table or aligned list, followed by a short summary of the most likely blocker. JSON mode should emit the full structured object without extra prose.

## Exit Codes

- `0`: all required checks passed
- `1`: one or more required checks failed
- `2`: tester usage or internal error

Warnings alone should not fail the process unless they prevent a required check from running.

## Failure Attribution Rules

The tool should avoid ambiguous conclusions when possible:

- If the gateway health check fails but direct endpoint inference succeeds, the primary issue is gateway or agent integration, not the model host.
- If direct endpoint reachability fails, downstream model and inference checks should be marked `skip` or `fail` with dependency context rather than duplicated generic errors.
- If `/api/ps` reports no loaded model or partial GPU residency, the tool should report that as a server-performance warning rather than a hard outage.
- If the local A2A handoff exits without usable output, the tool should report that explicitly instead of treating exit code `0` as success.
- If model presence cannot be confirmed directly, the tool should state whether success was inferred from a successful generation response.

## Implementation Notes

- Prefer the standard library to keep setup simple.
- Use `subprocess.run` with explicit timeouts and captured output for OpenClaw commands.
- Use `urllib.request` or `http.client` for HTTP checks unless a dependency is truly needed.
- Normalize exceptions into consistent evidence payloads.
- Keep the code modular so a later skill can import the check runner rather than only shelling out to the script.

## Testing

Testing for the initial implementation should include:

- local dry run against the current broken environment
- one run with `--json`
- one run with `--skip-a2a` to confirm optional behavior

The initial validation target is correctness of diagnosis and stable output shape, not full provider abstraction across every possible remote inference service.

## Non-Goals

- Managing or repairing OpenClaw configuration automatically
- Mutating model server state
- Supporting every inference API shape in the first version
- Replacing `openclaw doctor`

## Open Questions Resolved

- The tool should be Python, not shell.
- The default behavior should be a fuller suite that attempts to determine the true state of the stack, not only endpoint reachability.
- The tool should be reusable by future skills through JSON output and a stable CLI contract.
- The tool should live in `/home/jack/agent-tools/` so it can be shared by all agents.
