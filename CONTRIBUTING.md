# Contributing

Thanks for contributing to `agent-privacy`.

Please read our [Code of Conduct](CODE_OF_CONDUCT.md) before contributing.

## Development workflow

1. Fork or branch from the current working branch.
2. Install the local environment:

   ```bash
   bash install.sh
   ```

3. Run the relevant test suites before and after changes:

   ```bash
   .venv/bin/python -m pytest tests/ -q
   .venv/bin/python -m pytest agent-tools/pii-guard/tests/ -q
   ```

## Project layout

- `agent-tools/` - shared reusable tooling, including the `pii_guard` package and its tests
- `docs/` - public-facing documentation, including installation guidance
- `install/` - install-ready config files and examples
- `hooks/` - repo-level host wrapper scripts for Claude and Codex integrations
- `tests/` - regression coverage

## Contribution expectations

- keep changes scoped and surgical
- update docs when public behavior or install steps change
- preserve compatibility unless the change intentionally updates the runtime surface
- add or update tests when behavior changes

## Install/config changes

If you change host integration or backend configuration behavior, update all relevant surfaces together:

- `README.md`
- `docs/installation.md`
- files under `install/`
- any related tests

## Pull requests

Open a PR with:

- a clear summary of the behavior change
- any install or migration notes
- test results or validation notes
