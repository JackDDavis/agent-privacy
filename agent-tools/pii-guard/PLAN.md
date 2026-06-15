# PII Guard Re-Hardening Plan

Date: 2026-05-12
Environment: WSL Codex environment (`/home/jack`, Ubuntu via WSL)
Shared location: `/home/jack/agent-tools/pii-guard`

## Summary

Move shared PII guard logic and reusable validation tests into this neutral shared location, then make `.codex`, `.copilot`, and `.claude` hook scripts thin adapters.

The policy model is:

- `High`: hard block
- `Medium`: present safe choices, usually redact or handoff
- `Low`: allow user choice, such as proceed, redact, or stop

The hook strategy should follow the CRUD model:

- do not scan normal generation output
- do scan ingress surfaces where external or local content enters the agent context
- prioritize reads, document ingestion, command output, and tool results

## Shared Layout

Target structure:

```text
/home/jack/agent-tools/pii-guard/
  PLAN.md
  pii_guard/
    __init__.py
    client.py
    classifier.py
    locations.py
    redaction.py
    contracts.py
  tests/
    test_classifier.py
    test_contracts.py
    test_installed_codex_hooks.py
    test_installed_copilot_hooks.py
    test_installed_claude_hooks.py
```

Use the project or configured test environment:

```bash
python -m pytest
```

The environment should provide `pytest` and `requests`.

## Current State To Correct

- `.copilot/hooks/_filter_client.py` is currently acting as the shared library.
- Codex hooks import shared logic from `.copilot/hooks`, which is misleading.
- `.copilot/hooks` should be a Copilot runtime adapter directory, not the owner of shared PII logic.
- The repo contains the shared package and adapter tests; live hook logic should stay thin and delegate to shared code.
- The current plan must distinguish safe operational reads from data reads so config, hook, and skill inspection is not interrupted unnecessarily.
- Migration path for `_filter_client.py`: move content into `pii_guard/client.py`, leave a thin re-export shim in `.copilot/hooks/_filter_client.py` until all adapters are updated, then delete the shim.

## Key Changes

Create shared package modules:

- `pii_guard.client`: configurable filter client for the local/LAN filter endpoint
- `pii_guard.classifier`: merge model spans plus deterministic patterns into `High | Medium | Low | None`; include session resume command detection so operational resume prompts bypass prompt scanning
- `pii_guard.locations`: classify trusted operational roots, sensitive roots, and content-bearing project paths
- `pii_guard.redaction`: safe redaction and fallback redaction helpers
- `pii_guard.contracts`: agent-specific hook response builders for Codex, Claude, and Copilot

Keep runtime adapters thin:

- `/home/jack/.codex/hooks/*.py`
- `/home/jack/.copilot/hooks/*.py`
- `/home/jack/.claude/hooks/*.py`

Each adapter should:

- parse that agent's hook payload
- call shared `pii_guard` logic
- emit that agent's response contract

## Risk Categories

`High` should hard block:

- secrets
- account numbers
- SSN-like values
- private keys
- token or API key patterns when they cannot be safely redacted or locally handled
- credential-bearing URLs, such as URLs with token, key, signature, auth, password, or secret query parameters

`Medium` should present safe choices, usually redact or handoff:

- emails
- phone numbers
- street addresses
- token or API key patterns when the user can choose between redaction and local-agent handoff
- sensitive document snippets that remain useful after redaction

`Low` should allow user choice:

- names
- dates
- weak identity hints
- normal URLs without embedded credentials or sensitive query parameters

High risk always wins over medium and low.

## URL Policy

Plain URLs are allowed by default. A URL should not be treated as PII just because it is a URL.

Escalate URLs only when they contain sensitive material:

- query parameters or fragments named like `token`, `api_key`, `apikey`, `key`, `secret`, `signature`, `sig`, `password`, `auth`, `access_token`, `refresh_token`, or `code`
- embedded credentials in the authority section, such as `https://user:password@example.com`
- signed URLs or pre-signed storage URLs where the signature grants access
- private internal URLs when the surrounding task indicates the URL itself is sensitive

For credential-bearing URLs, redact the sensitive parameter values when possible. If the URL needs local analysis with the raw credential-bearing value intact, route to handoff.

## Token And Key Policy

Token and key findings are not always a single fixed action.

Default behavior:

- known live-secret patterns or private keys: `High`, block or handoff
- token-like values in user prompts: present a choice between redaction and handoff when redaction preserves the task
- token-like values in command output: redact by default unless the user explicitly requested local private analysis
- token-like values in write/execute commands: block if they would expose the value to logs, process args, shell history, or external services

User-facing options should remain the three-option model:

- `allow`: only available for clean content, trusted operational reads, or explicit user override where policy permits it
- `redact`: replace sensitive values and continue in the frontier agent
- `handoff`: send content to the appropriate private processing path — see Handoff Router below

The policy engine can choose which options to show. For example, a private key should not offer `allow`; a token-like test fixture in a trusted hook test may offer `allow`, `redact`, or `handoff`.

## Safe Locations

Trusted operational paths should not be interrupted for ordinary read-only inspection. These reads support agent setup, hook debugging, and configuration work rather than user-data ingestion.

Trusted operational roots:

- `/home/jack/.codex/`
- `/home/jack/.copilot/`
- `/home/jack/.claude/`
- `/home/jack/.openclaw/`
- `/home/jack/.agents/`
- `/home/jack/agent-tools/`
- `/home/jack/docs/`
- `/home/jack/.venvs/`

Safe-location reads should pass when:

- the operation is read-only
- the target is config, hook code, skill instructions, docs, test fixtures, or shared agent tooling
- no explicit high-risk literal is present in the command or returned content

Examples that should not be interrupted:

- reading `/home/jack/.codex/config.toml`
- reading `/home/jack/.codex/hooks.json`
- reading `/home/jack/.openclaw/openclaw.json`
- reading hook scripts under `.codex`, `.copilot`, or `.claude`
- reading skills under `.agents`, `.codex/skills`, or `.openclaw/skills`
- inspecting `/home/jack/agent-tools`

Safe location does not mean blanket trust.

Still scan or block when:

- the path is a known secret file such as `.env`, private key material, credential stores, token caches, or password files
- the command includes explicit secret, account, private-key, or token literals
- the operation writes, copies, uploads, posts, or otherwise exfiltrates content
- the content is user/customer/tenant/tax/legal/medical data stored under an otherwise trusted root

Trusted operational reads with incidental low or medium PII should usually be allowed or silently suppressed. High-risk material still routes by the max-risk policy.

## Handoff Router

The handoff path splits into two outcomes depending on sensitivity and transformation complexity. This distinction belongs in `contracts.py` (response rendering) and `classifier.py` (which outcome to select). Full handoff router work remains a separate effort; this is a scoped fix to prevent everything routing to OpenClaw by default.

- `model_transform`: moderate sensitivity; simple transformation (strip PII, summarize, reformat); frontier model can safely process the result. Return content plus a transform instruction in `additionalContext`. Fast, no OpenClaw latency.
- `handoff_to_openclaw`: content must not reach the frontier model at all (raw credentials, private keys, bulk account data) or requires local context/tools. Route to OpenClaw; no content in the response.

## CRUD-Aware Hook Policy

Do not run the PII guard on normal generation just because the agent generated text.

Do run the PII guard on ingress/read-style operations:

- file reads
- document reads
- command output
- OCR or extracted text
- clipboard/import-like payloads where supported
- tool results before they are added to the frontier context

Pre-execution Bash should focus on:

- commands that contain High-risk material directly
- commands that attempt to read known sensitive locations
- commands structurally likely to expose secrets
- CRUD classification plus safe-location classification before deciding whether a scan is necessary

Post-tool output should:

- scan capped content
- use deterministic fallback redaction when the model misses obvious PII
- append a truncation warning when content beyond the scan cap was not scanned
- suppress low-value interruptions for trusted operational reads unless high-risk content appears
- never surface raw content in `stopReason` when the filter service is unavailable; emit `warn` with no content for low-risk operations, `block` with no content for high-risk

Note: the Claude Code `PostToolUse` hook fires on `Bash`, `Read`, `Edit`, and `Write` tool calls — not Bash only. Trusted path and CRUD classification must account for file tool operations, not only shell commands.

## Call Impact Constraints

- Keep prompt and pre-tool checks fast.
- Use deterministic local patterns before making extra network calls where possible.
- Cap scan bytes for large tool output.
- Do not add OpenClaw or direct inference calls to the normal PII guard path in this hardening pass.
- Keep direct inference and OpenClaw work scoped to the separate handoff router effort.

## Reusable Tests

Shared unit tests:

- risk precedence: `High` beats `Medium` and `Low`
- deterministic pattern detection for SSN-like values, common tokens, email, phone, URL, and address
- URL classification: normal URLs allowed, credential-bearing URLs escalated
- token/key decisioning: redact versus handoff options by context
- redaction fallback for model misses
- malformed placeholder repair
- contract builders for Codex, Claude, and Copilot
- CRUD event classification
- safe-location classification for trusted operational reads versus sensitive files

Installed hook tests:

- clean prompt passes silently where prompt scanning remains enabled
- session resume prompt (`resume session <id>`, `codex resume <id>`) passes without interruption
- prompt email routes to `Medium`
- prompt name routes to `Low`
- prompt secret routes to `High`
- filter unavailable on prompt: block with no content (fail-closed)
- pre-Bash command with token-like content blocks even when model spans miss it
- post-Bash output with obvious email redacts even when model spans miss it
- read/document-like output is scanned and redacted
- generation-like output is not scanned by the PII guard
- trusted config reads are not interrupted
- trusted hook and skill reads are not interrupted
- explicit secrets in trusted paths still route to High
- normal URLs pass without interruption
- credential-bearing URLs redact or handoff
- filter unavailable on low-risk post-tool: warn with no content exposed
- filter unavailable on high-risk post-tool: block with no content exposed

Live smoke tests:

- configured filter endpoint returns `status: ok`; tests should use `PII_GUARD_FILTER_URL` when the default localhost endpoint is not appropriate
- installed Codex hooks execute successfully from the current user's home directory
- Copilot tests run through the project or configured test environment, not a hardcoded workstation venv
- optional integration tests hit the real filter endpoint and are clearly marked
- live post-tool contract probes cover Claude `updatedToolOutput`, Copilot `modifiedResult`, and Codex block-with-redacted-feedback

## Assumptions

- Shared code belongs in the reusable `agent-tools/pii-guard` package. No shared logic goes into any agent-specific directory (`~/.codex/`, `~/.copilot/`, `~/.claude/`).
- Shared tests use the project or configured test environment.
- The filter endpoint is configurable; do not hardcode workstation-specific LAN addresses in reusable tests or shared code.
- `.copilot/hooks` remains a runtime adapter directory only.
- This plan is for PII guard hardening. The full handoff router is a separate effort; the `model_transform` vs `handoff_to_openclaw` split is the only handoff work in scope here.
