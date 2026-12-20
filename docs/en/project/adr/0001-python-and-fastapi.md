# ADR 0001: Python and FastAPI for the service

**Status:** Accepted

## Context

The order asks for established technology that can be maintained with common skills (01, Constraints). The system parses SBOMs, compares versions in many ecosystems and serves an API and a simple UI.

## Decision

Write the service in Python (3.11 or later; the image uses 3.13) with FastAPI (API and UI), SQLAlchemy 2 (database access), Alembic (migrations) and Jinja templates (UI). Version ranges use `univers` and package URLs use `packageurl-python`, which already handle the ecosystems' version rules.

## Consequences

- Python is widely known, and the libraries for purls and version ranges exist only at this quality in Python.
- FastAPI gives an OpenAPI description of the API for free (the API specification, [openapi.json](../../../project/openapi.json)).
- Raw speed is lower than in a compiled language. The verdict path is kept short instead ([0003](0003-read-only-verdict-and-worker.md)), and it meets NFR-1 and NFR-2.
