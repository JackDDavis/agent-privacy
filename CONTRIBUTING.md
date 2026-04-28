# Contributing

Thanks for contributing to `privacy-router`.

## Development workflow

1. Fork or branch from the current working branch.
2. Install the local environment:

   ```bash
   bash install.sh
   ```

3. Run the test suite before and after changes:

   ```bash
   .venv/bin/python -m pytest tests/ -q
   ```

## Project layout

- `docs/` - public-facing documentation
- `install/` - install-ready config files and examples
- `hooks/` - executable host wrappers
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
