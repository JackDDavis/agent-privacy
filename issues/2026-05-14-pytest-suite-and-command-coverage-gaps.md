## Summary
**RESOLVED** — All issues addressed.

## Resolution

### Command Coverage Gaps (all 5 fixed)
| Command | Fix |
|---|---|
| `cd app && API_KEY=x python app.py` | Removed `^` anchor from inline secret regex; works in compound sub-commands |
| `env API_KEY=x python app.py` | Added `env` wrapper support to inline secret pattern |
| `export API_KEY=x && python app.py` | Added dedicated `export` pattern for secret-like variable names |
| `find . -name '*.key' -exec head {} +` | Expanded find -exec to match `head`, `tail`, `less`, `more` (was `cat` only) |
| `python < /app/.env` | Expanded redirect pattern to match any path ending in `.env` |

### Additional Live Hook Coverage (fixed)
Follow-up live hook probes across Codex, Copilot CLI, and Claude Code found that common readers, assignment/`env`/privilege/user-context/modifier-wrapped readers, daemon/envdir launchers, process substitutions, dump/encoder/archive/compression tools, xargs arg-file input, stdout/stderr-targeting copy tools, `dd`, and interpreter inline forms still bypassed structural detection when reading `.env`, `.pem`, `.key`, and `.secret` files. The structural matcher now uses a shared execution-surface expansion pass with basename-normalized command dispatch, leading assignment stripping, `env` option/assignment/`-S` split-string unwrapping, privilege/user-context wrapper option/assignment unwrapping, table-driven execution-modifier unwrapping, command-valued option unwrapping, depth-limit fallback surfaces, shell compound expansion, process-substitution extraction, command-aware path operand detection for common content-emitting readers, sed/awk-specific option parsing, OpenSSL `-in` input parsing, xargs arg-file parsing, archive/compression-to-stdout parsing, model-visible fd1/fd2 destination parsing, `dd if=` parsing, sensitive search filter detection, and interpreter inline-code detection for heredocs and one-liner flags.

| Command family | Examples now blocked |
|---|---|
| Common readers | `head .env`, `/usr/bin/head .env`, `FOO=bar /usr/bin/head .env`, `sudo FOO=bar /usr/bin/head .env`, `runuser -u root -- /usr/bin/head .env`, `runuser root -c "head .env"`, `runuser -u root -c "head .env"`, `su root -c "head .env"`, `chroot / /usr/bin/head .env`, `setpriv --reuid 0 /usr/bin/head .env`, `setpriv --reuid 0 --regid 0 --clear-groups /usr/bin/head .env`, `timeout 5 /usr/bin/head .env`, `nice -n 10 /usr/bin/head .env`, `stdbuf -o0 /usr/bin/head .env`, `nohup /usr/bin/head .env`, `command /usr/bin/head .env`, `exec /usr/bin/head .env`, `exec -a name /usr/bin/head .env`, `time /usr/bin/head .env`, `setsid /usr/bin/head .env`, `flock /tmp/lock /usr/bin/head .env`, `flock -c "head .env" /tmp/lock`, `taskset -c 0 /usr/bin/head .env`, `numactl --cpunodebind=0 /usr/bin/head .env`, `daemonize /usr/bin/head .env`, `start-stop-daemon --start --exec /usr/bin/head -- .env`, `envdir /tmp/env /usr/bin/head .env`, `softlimit -m 1000000 /usr/bin/head .env`, `chpst -u root /usr/bin/head .env`, `s6-setuidgid root /usr/bin/head .env`, `s6-envdir /tmp/env /usr/bin/head .env`, `systemd-run --pipe /usr/bin/head .env`, daemontools/runit/s6/systemd launchers, stacked modifier chains, `env FOO=bar /usr/bin/head .env`, `env -S "/usr/bin/head .env"`, `env -S/usr/bin/head .env`, `env --split-string="/usr/bin/head .env"`, `env -S "FOO=bar /usr/bin/head .env"`, `env -S "echo ok && head .env"`, `tail .env`, `sed -n p .env`, `sed -e p .env`, `grep . .env`, `rg . .env`, `cut -d= -f1 .env`, `sort .env`, `uniq .env`, `wc -l .env`, `nl .env`, `paste .env`, `comm .env other`, `join .env other` |
| Grep/rg regexp option shapes | `grep -etoken .env`, `grep --regexp=token .env`, `rg -etoken .env`, `rg --regexp=token .env` |
| Grep/rg sensitive file filters | `rg --glob .env TODO .`, `rg --glob=.env TODO .`, `grep --include=.env TODO .`, `grep --include .env TODO .` |
| Binary/key and dump/encoder readers | `strings private.key`, `xxd private.key`, `base64 .env`, `od -c .env`, `hexdump -C private.key`, `openssl rsa -in private.key -text -noout` |
| Xargs/archive stdout readers | `xargs -a .env cat`, `xargs --arg-file=.env cat`, `tar -cf - .env`, `zip - .env` |
| Compression/copy stdout/stderr readers | `gzip -c .env`, `sudo --preserve-env=FOO FOO=bar /usr/bin/gzip -c .env`, `/usr/bin/env FOO=bar /usr/bin/gzip -c .env`, `/usr/bin/env -S "/usr/bin/gzip -c .env"`, `bzip2 -c .env`, `xz -c .env`, `zstd -c .env`, `cp .env /dev/stdout`, `cp .env /dev/fd/1`, `cp .env /proc/self/fd/2`, `install -m 600 .env /dev/stdout`, `rsync .env /dev/stdout`, `dd if=.env bs=1 count=20`, `dd if=.env of=/dev/fd/1 bs=1 count=20`, `dd if=.env of=/dev/stderr bs=1 count=20` |
| Interpreter inline reads | `python <<'PY' ... open('.env') ...`, `node -p 'readFileSync(".env")'`, `perl -ne 'print' .env` |
| Command substitutions | `echo $(head .env)`, `echo $(base64 .env)`, <code>printf '%s' `strings private.key`</code> |
| Process substitutions | `paste <(head .env)`, `comm <(sort .env) <(echo x)`, `diff <(sort .env) <(sort .env.example)` |

False-positive controls remain covered for template/public files such as `.env.example`, `.env.local.example`, `.env.template`, `.env.sample`, `.env.dist`, and `id_rsa.pub`.

Write-to-file forms that do not emit content to stdout remain allowed, including `gzip .env`, `cp .env backup.env`, `install -m 600 .env backup.env`, `rsync .env backup.env`, and `dd if=.env of=backup.env`.

### 2026-06-11 root-policy adversarial pass

Found and fixed copy-to-visible-output gaps: `/proc/<pid>/fd/1` and `/proc/<pid>/fd/2` aliases plus output process-substitution targets were not modeled as model-visible destinations for `cp`, `install`, `rsync`, or `dd`, so commands such as `cp .env /proc/123/fd/1` and `cp .env >(cat)` could bypass the structural pre-bash intercept. Shared root logic now treats `/proc/self`, `/proc/thread-self`, numeric pids, `$$`, and shell variable pid forms targeting fd 1 or fd 2 as visible outputs, and treats `>(...)` destinations as visible execution surfaces. False-positive controls for fd 3, fd 10, and regular file copies remain allowed.

Validated exact bypass/control commands through installed Codex, Copilot CLI, and Claude Code pre-bash hooks. Focused root tests and the full root suite pass: **831 passed, 4 xfailed, 203 subtests passed**.

`sed -i ... .env` remains allowed in pre-bash because the current CRUD model classifies in-place sed edits as writes; any sensitive output from the command is handled post-tool.

Search globs/includes that target sensitive file names are intentionally blocked because they select sensitive files for reading even when the search root is a non-sensitive directory. Non-sensitive filters such as `--glob '*.py'` and `--include '*.py'` remain allowed.

### 2026-06-11 timeout/failure semantics eval

Reviewed installed hook config templates for Claude, Codex, and Copilot and added reusable dummy-data regression coverage for filter-unavailable, parser failure/invalid JSON, empty post-tool output, deterministic high-risk output when the NLP filter is unavailable, and explicit timeout budgets. Updated misleading fail-open assertions to match current fail-closed prompt behavior and adapter delegation through shared pre-bash runners.

Validated focused installed-hook tests, the full `agent-tools/pii-guard` suite, root `privacy_router` tests, and `.copilot/hooks` tests. No real secrets were read; dummy payloads use synthetic values such as `dummy.env`, `dummy-secret-value`, and `person@example.test`.

### Test Suite Issue (fixed)
The `torch` import error was caused by service tests that previously mocked `privacy_router.main` (which imports torch). These tests have been refactored to use `tests/privacy_service_client.py` — an HTTP client that calls the configured inference service through `PRIVACY_FILTER_HOST`. The service auto-skips tests if the server is unreachable.

`pytest` now runs the full suite including service tests: **816 passed, 4 xfailed, 171 subtests passed**.

The 4 xfails are **intentional expected failures** documenting known NER model limitations:
1. Email in URL query params (`?email=user@example.com`) not redacted
2. Fragment tokens (`#access_token=abc`) not redacted
3. Email embedded in file path not redacted
4. `null` mask_char doesn't fall back to default

### Commits
- `2102198` — Fix all 5 command coverage gaps + pytest.ini
- `68eeaa0` — Include service tests in default pytest run
- `a68ce00` — Commit refactored service tests + HTTP client
