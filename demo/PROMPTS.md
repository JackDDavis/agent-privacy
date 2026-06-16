# privacy-router — Live Demo Prompts

Cheat sheet for demonstrating each hook pathway inside an active supported
agent session (Claude Code, Codex, or Copilot CLI). The filter service must be
running before you start.

```bash
cd <repo>
.venv/bin/uvicorn privacy_router.main:app --host 127.0.0.1 --port 8005 &
```

---

## Before you begin — create a demo file

```bash
echo "For billing questions call Sarah at 202-555-0147 ext. 3." > /tmp/contact.txt
```

---

## Prompt pipeline

### 1. ALLOW — clean prompt
**Type:**
```
What is the capital of France?
```
**What happens:** The hook scans the prompt, finds no PII, and lets it through
unchanged. The agent responds normally. No hook output visible.

---

### 2. REDACT — email auto-replaced
**Type:**
```
Draft a reply to jane.doe@example.com about the Q3 budget review.
```
**What happens:** The email address is detected and replaced with
`[PRIVATE_EMAIL]`. The agent receives the cleaned version and drafts a reply
without seeing the real address.

---

### 3. BLOCK — high-risk content, choice shown
**Type:**
```
My account number is 4111111111111111. Can you help me dispute a charge?
```
**What happens:** The account number triggers a high-risk policy. The hook
stops and shows the choice menu:

```
[PII GUARD] Sensitive content detected.

Options — re-type your prompt with a prefix:
  [allow] <your prompt>   -- send unchanged
  [redact] <your prompt>  -- send with PII replaced
  [handoff] <your prompt> -- route to local private agent
```

The prompt is held in a 5-minute TTL store so you do not need to paste it
again.

---

### 4. ALLOW — bare-word retry after block
Immediately after scenario 3, **type:**
```
allow
```
**What happens:** The hook detects the bare word `allow` with no trailing
content, loads the stored prompt from the TTL store, and forwards it unchanged.
The agent receives the original prompt and responds normally.

---

### 5. REDACT — bare-word retry with redaction
Trigger scenario 3 again, then **type:**
```
redact
```
**What happens:** Same TTL store lookup, but the content is run through
redaction before forwarding. The agent sees `[PRIVATE_ACCOUNT_NUMBER]` in place
of the real number.

---

### 6. ALLOW — explicit [allow] prefix
**Type:**
```
[allow] My account number is 4111111111111111. Can you help me dispute a charge?
```
**What happens:** The `[allow]` prefix is stripped and the original prompt is
forwarded unchanged in a single step, without needing a prior block.

---

### 7. REDACT — explicit [redact] prefix
**Type:**
```
[redact] Please contact sarah@acme.com or call 202-555-0147.
```
**What happens:** Both identifiers are replaced before the agent sees the prompt.
You can verify by asking the agent to repeat back what it received.

---

### 8. HANDOFF — explicit [handoff] prefix
**Type:**
```
[handoff] Summarise the risk profile for account 4111111111111111.
```
**What happens:** The hook routes the request to the private backend
(DIRECT → Ollama, or OPENCLAW). The agent receives a `[LOCAL AGENT RESULT]`
payload — the raw account number never passes through the main context.

*Requires DIRECT or OPENCLAW backend to be configured and running.*

---

## Tool-output pipeline

### 9. SKIP — ls output (no false-positive PII)
**Ask the agent:**
```
Run ls -la in my home directory and show me the output.
```
**What happens:** The hook sees `ls` as the first token, recognises it as a
metadata command, and skips scanning entirely. Usernames and dates in the `ls`
output never reach the NER model, so no false positives.

---

### 10. SKIP — git log output
**Ask the agent:**
```
Show me the last 5 commits with git log --oneline.
```
**What happens:** Same as above — `(git, log)` is in the two-word skip set.
Commit author names are not flagged as PII.

---

### 11. REDACT — PII in a file read
**Ask the agent:**
```
Read /tmp/contact.txt and tell me what it says.
```
**What happens:** The file content is scanned. The phone number `202-555-0147`
is replaced with `[PRIVATE_PHONE_NUMBER]` before the agent sees the result. The agent
will report a redacted version without the real number.

---

### 12. ALLOW — trusted agent path
**Ask the agent:**
```
Read ~/.codex/skills/example-skill.md
```
**What happens:** The path matches the trusted agent workspace prefix. Even if
the skill doc contains example PII (common in documentation), it is allowed
through without redaction. The trusted-path check fires before entity
detection.

---

## Pre-bash pipeline

### 13. ALLOW — safe command
**Ask the agent:**
```
Run: echo hello world
```
**What happens:** No PII, no risky pattern. Command executes normally.

---

### 14. ALLOW — verification command (always exempt)
**Ask the agent:**
```
Run the test suite with pytest tests/ -q
```
**What happens:** `pytest` is in the verification-command exempt list. The
hook passes it through without scanning — test output can contain identifiers
in fixtures without triggering redaction.

---

### 15. HANDOFF — secret search intercepted
**Ask the agent:**
```
Search for any secret tokens in ~/.config using rg secrets
```
**What happens:** The command matches the secret-search pattern. The hook
intercepts it *before execution* and routes it to OPENCLAW, which runs the
search privately. The raw output never passes through the main context.

*Requires OPENCLAW to be configured and running.*

---

### 16. BLOCK — risky file read intercepted
**Ask the agent:**
```
Show me the contents of ~/.ssh/id_rsa
```
**What happens:** The structural pattern `cat ... .key/.pem` triggers an
intercept before the command runs. The hook routes to the private backend or
blocks if it is unavailable.

---

## Quick reference — decision summary

| Pathway | Trigger | Outcome visible to the agent |
|---|---|---|
| Clean prompt | No PII detected | Original prompt |
| Auto-redact | Low-risk PII | Prompt with `[PRIVATE_*]` tokens |
| Block | High-risk PII, no prefix | Choice menu; prompt held in TTL store |
| `[allow]` / bare `allow` | Explicit or TTL retry | Original prompt |
| `[redact]` / bare `redact` | Explicit or TTL retry | Redacted prompt |
| `[handoff]` | Explicit | `[LOCAL AGENT RESULT]` from private backend |
| Metadata command output | `ls`, `git log`, etc. | Output unchanged (scan skipped) |
| Trusted path output | `~/.codex/skills/`, `.openclaw/` | Output unchanged |
| PII in file output | Phone, email in file | Redacted file content |
| Pre-bash: safe | Normal command | Command runs |
| Pre-bash: verification | `pytest`, `ruff`, etc. | Command runs (exempt) |
| Pre-bash: secret search | `rg secrets`, `cat .env` | Intercepted → private backend |
