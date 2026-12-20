# Contributing to SBOMinator

SBOMinator is open source under the Apache License 2.0, owned and maintained by M1SU Consulting. Bug reports,
feature requests and pull requests are welcome.

## Reporting a bug

Open an issue with the **Bug report** form. Say which version you run, where it runs, what happened and how
to reproduce it. Remove API keys, passwords, tokens and internal host names first.

Security problems are never reported in a public issue. See [SECURITY.md](SECURITY.md).

## Asking for a feature

Open an issue with the **Feature request** form. Describe the need first, then your idea. M1SU Consulting
decides what goes into the project and when.

## Changing the code

1. Fork the repository and create a branch from `main`.
2. Set up a development environment. You need Python 3.11 or later and PostgreSQL:

   ```sh
   pip install -e '.[dev]'
   # The tests use this database by default; set SBOMINATOR_DATABASE_URL to use another.
   createdb -O sbominator sbominator_test   # user and password: sbominator
   pytest -q
   ```

   [docs/local-testing.md](docs/local-testing.md) shows how to run the whole stack with Docker.
3. Make the change, with tests. A bug fix comes with a test that fails without the fix.
4. Check before you open the pull request:
   - `pytest -q` passes, and coverage stays at 90 % or more.
   - A change to the data model has an Alembic migration, and `alembic check` passes.
   - A change to the API updates `docs/project/openapi.json` (`python scripts/export_openapi.py`).
   - `CHANGELOG.md` has a line under *Unreleased*.
5. Open a pull request against `main` and describe what it changes and why.

All changes to `main` go through pull requests, and every check must be green before a merge. M1SU Consulting
reviews and merges them.

## The stability promise

The API, settings, command line and webhooks are public interfaces. [docs/stability.md](docs/stability.md) says
what may change in a minor version and what only in a new major version. A change that breaks them is not
merged before the next major version.

## Licence of contributions

By opening a pull request you agree that your contribution is licensed under the Apache License 2.0, like the
rest of the project (section 5 of the licence).
