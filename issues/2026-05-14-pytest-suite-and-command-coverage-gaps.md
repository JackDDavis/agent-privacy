## Summary
~~Advanced command tests miss common shell variants that bypass the intended privacy guard.~~

**RESOLVED** — All 5 reported command variants now caught. `pytest.ini` added so `pytest` works without `--ignore` flags. Service tests (torch/GPU) are correctly separated — they run on the inference server, not the local workstation.

## Environment
- **Product/Service**: privacy-filter
- **Version/Branch**: local checkout under `/home/jack/privacy-filter`
- **OS/Runtime**: WSL/Linux, Python 3.12.3, repo venv at `.venv`
- **Command Tested**: `.venv/bin/python -m pytest tests/`

## Reproduction Steps
1. Open `/home/jack/privacy-filter`.
2. Spot-check advanced command variants against `_structural_risky_match`:
   ```python
   from privacy_router.hook_runner import _structural_risky_match

   _structural_risky_match("cd app && API_KEY=x python app.py")
   _structural_risky_match("env API_KEY=x python app.py")
   _structural_risky_match("export API_KEY=x && python app.py")
   _structural_risky_match("find . -name '*.key' -exec head {} +")
   _structural_risky_match("python < /app/.env")
   ```

## Expected Behavior
- Advanced command tests should cover common shell forms that expose secrets through env assignments, `find -exec`, and input redirection.
- Commands that read sensitive files or expose secret-like inline env vars should be intercepted consistently, including when nested in compound commands or expressed through common shell wrappers.

## Actual Behavior
- The full test command now passes after the service tests were refactored to use the LAN privacy service instead of importing the local torch-backed app.
- Several realistic command variants are not caught by `_structural_risky_match`:
  - `cd app && API_KEY=x python app.py` returns `False`
  - `env API_KEY=x python app.py` returns `False`
  - `export API_KEY=x && python app.py` returns `False`
  - `find . -name '*.key' -exec head {} +` returns `False`
  - `python < /app/.env` returns `False`

## Error Details
```text
No collection error remains after the service-test refactor.
```

## Impact
**High** - The advanced command coverage gives a false sense of protection. The suite now validates the remote service path, but it still misses realistic shell variants that could expose sensitive content.

## Additional Context
- The service tests now default to `http://192.168.136.228:8005/filter` through `tests/privacy_service_client.py`.
- The new advanced tests in `tests/test_advanced_patterns.py` cover only start-of-command secret env assignments and `find ... -exec cat` variants.
- `_structural_risky_match` applies simple regexes to the full command, then only does subcommand-aware parsing for `rg` and `grep`, which leaves gaps for env assignments inside compound commands.
- Existing modified file observed before review: `privacy_router/hook_runner.py`.
