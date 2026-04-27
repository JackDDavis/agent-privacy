# Quickstart: Layered Privacy Routing System

## Prerequisites

1. Privacy filter service running: `cd /home/jack/privacy-filter && .venv/bin/uvicorn main:app --host 127.0.0.1 --port 8005`
2. Claude Code hooks installed: `pii-filter.sh` and `pii-filter-read.sh` in `~/.claude/hooks/`
3. Hook configuration in `~/.claude/settings.json` (UserPromptSubmit, PostToolUse/Read)

---

## Scenario 1: Clean prompt ΓÇö Allow

Submit a prompt with no PII:

```
Help me refactor the session manager class.
```

**Expected**: Hook exits silently. Prompt passes through unchanged.  
**Verify**: No output from hook. No entry in `/tmp/privacy-hook-decisions.jsonl`.

---

## Scenario 2: Redactable prompt ΓÇö Auto-redact

Submit a prompt with a low-risk email address:

```
Email the report to alice@example.com.
```

**Expected**: Hook auto-redacts and submits:
```
Email the report to [PRIVATE_EMAIL].
```
Annotation in hook stderr: `[pii-filter] PII detected and redacted: ...`

**Verify**:
```bash
cat /tmp/privacy-hook-decisions.jsonl | tail -1 | python3 -m json.tool
# action: "redact", matched_policy: "prompt_redactable"
```

---

## Scenario 3: High-risk prompt ΓÇö User choice block

Submit a prompt with an account number or secret:

```
My API key is sk-abc123xyz and I need help rotating it.
```

**Expected**: Hook blocks with a message:
```
[PII GUARD] Sensitive content detected.

Options:
  [allow]   ΓÇö send your original prompt unchanged
  [redact]  ΓÇö send with PII replaced (recommended)
  [handoff] ΓÇö route to local private agent

Re-submit your prompt with one of these prefixes.
```

**Verify**: `{"continue": false, "stopReason": "[PII GUARD] ..."}` in hook output.

---

## Scenario 4: Explicit allow override

Re-submit the high-risk prompt with an explicit allow prefix:

```
[allow] My API key is sk-abc123xyz and I need help rotating it.
```

**Expected**: Hook strips the `[allow] ` prefix and allows the original prompt through.

---

## Scenario 5: Explicit handoff

Re-submit with handoff prefix:

```
[handoff] My API key is sk-abc123xyz and I need help rotating it.
```

**Expected**:
1. Hook calls `route_to_local_agent()` with the prompt content
2. OpenClaw (or configured agent) processes it locally
3. Hook injects the shaped result back as `userPromptSubmitResult`:
   ```
   [LOCAL AGENT RESULT]
   The API key sk-abc123xyz has been identified as a secret credential.
   [Actionable]: Rotate the key in your provider dashboard and update any .env files.
   ```

**Verify**: Audit log shows `action: "handoff"`, `matched_policy: "prompt_explicit_handoff"`.

---

## Scenario 6: Degraded mode

Stop the privacy filter service, then submit any prompt:

```bash
pkill -f "uvicorn main:app" || true
```

Then submit:
```
Summarize my notes.
```

**Expected**:
```
[PRIVACY FILTER DEGRADED] The privacy filter service is unreachable.
Restart it with: cd /home/jack/privacy-filter && .venv/bin/uvicorn main:app --host 127.0.0.1 --port 8005
```

**Verify**: `degraded: true` in the audit log entry. No sensitive content leaked.

---

## Scenario 7: PostToolUse Read ΓÇö Redacted file content

Read a file containing a phone number:

```
Read /home/jack/notes/contact-list.txt
```

If the file contains `Call Bob at 555-867-5309`:

**Expected**: Claude sees `additionalContext` with:
```
PRIVACY FILTER: File contained PII that has been redacted. Redacted version:
Call Bob at [PRIVATE_PHONE]
```

---

---

## Scenario 8: PreToolUse Bash — Risky command intercept

Claude attempts to run a command that searches for secrets:

```
rg -n secret /home/jack/project/.env
```

**Expected**: Hook intercepts before Claude runs the command:
```
[LOCAL EXEC]

[LOCAL AGENT RESULT]
The command was processed locally to prevent secret exposure.

Secrets found in .env were not transmitted to the remote model.
```

**Verify**: Command was NOT executed by Claude. Audit log shows intercept.

---

## Scenario 9: PreToolUse Bash — Verification command exempt

Claude runs a test command:

```
pytest tests/ -v
```

**Expected**: Hook exits silently. Command runs normally.

---

## Scenario 10: PreToolUse Bash — Degraded structural block

Stop the filter service, then Claude attempts:

```
rg -n password /home/jack/project/config.yaml
```

**Expected**:
```
[PRE-BASH DEGRADED] The privacy filter is unavailable. This command has been blocked because it structurally matches a risky pattern.
```

---

## Scenario 11: PreToolUse Bash — Degraded no-match pass-through

With filter service stopped, Claude attempts:

```
ls -la /tmp
```

**Expected**: Hook exits silently. Command runs normally (no structural match, no scan available).

## Manual pf CLI check

```bash
echo "Contact john@example.com" | /home/jack/.local/bin/pf
# Output: Contact [PRIVATE_EMAIL]

echo "C:\Users\jack\project\file.py" | /home/jack/.local/bin/pf
# Output: C:\Users\jack\project\file.py (unchanged ΓÇö path allowed)

echo "https://api.example.com/v1?token=secret123" | /home/jack/.local/bin/pf
# Output: https://api.example.com/v1?token=[REDACTED]
```

---

## Audit log

```bash
cat /tmp/privacy-hook-decisions.jsonl | python3 -c "
import sys, json
for line in sys.stdin:
    d = json.loads(line)
    print(d['action'], '|', d['matched_policy'], '|', d.get('degraded', False))
"
```
