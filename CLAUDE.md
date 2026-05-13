<!-- SPECKIT START -->
For additional context about technologies to be used, project structure,
shell commands, and other important information, read the current plan
at specs/003-pii-guard-detectors/plan.md
<!-- SPECKIT END -->

## Reusable Hook Code

- Shared privacy behavior belongs under `agent-tools/pii-guard/pii_guard/` or another shared package module, not inside `.claude/`, `.codex/`, or `.copilot/` hook adapters.
- Installed hook adapters should remain thin: decode the host payload, call shared `pii_guard` helpers, and emit the host-specific response shape.
- Reusable modules must not hardcode this workstation's username, WSL distro, checkout path, venv path, or Windows profile path. Prefer `Path.home()`, `sys.executable`, module-relative paths, environment variables, or install-time template rendering.
- Environment-specific absolute paths are acceptable in installed local config, tests/fixtures, or docs, but should be called out as local examples rather than library behavior.
- Before committing hook changes, run a sweep for local constants such as `/home/jack`, `C:\Users\jackd`, `wsl.exe -d Ubuntu`, `.venvs/shared-tools`, and `.npm-global` and classify each hit as shared code, adapter/config, test, or documentation.
