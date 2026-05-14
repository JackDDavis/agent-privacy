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

### Test Suite Issue (fixed)
The `torch` import error was caused by service tests that previously mocked `privacy_router.main` (which imports torch). These tests have been refactored to use `tests/privacy_service_client.py` — an HTTP client that calls the inference server at `192.168.136.228:8005`. The service auto-skips tests if the server is unreachable.

`pytest` now runs the full suite including service tests: **789 passed, 4 xfailed**.

The 4 xfails are **intentional expected failures** documenting known NER model limitations:
1. Email in URL query params (`?email=user@example.com`) not redacted
2. Fragment tokens (`#access_token=abc`) not redacted
3. Email embedded in file path not redacted
4. `null` mask_char doesn't fall back to default

### Commits
- `2102198` — Fix all 5 command coverage gaps + pytest.ini
- `68eeaa0` — Include service tests in default pytest run
- `a68ce00` — Commit refactored service tests + HTTP client
