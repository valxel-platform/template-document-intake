# Working on this repo

Built from the Valxel template for document intake (uploads, checks, extraction, review). README.md explains the design; this file
is what to know before changing it.

## Commands

```bash
uv sync
uv run pytest      # VALXEL_TEST_DATABASE_URL=postgresql://... also runs the Postgres store tests
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

Run all of them before you call a change done.

## Where a change goes

| To change | Edit |
| --- | --- |
| Which documents the product takes, the fields read, how long they're kept | `intake.yaml`, read by `config.py` |
| What happens to an upload, in order | `pipeline.py` |
| File type and malware checks | `checks.py` |
| Reading fields (through the LLM gateway) | `extraction.py` |
| Storage buckets | `storage.py` |
| API | `app.py`; caller identity in `auth.py` |
| Configuration | `settings.py` (prefix `INTAKE_`) |

## Conventions

- New behavior goes behind the feature's flag: `flags.enabled("<key>", user=...)`.
- Record what the feature's goal counts with `events.record("<event>")` (from `valxel`): categories only, never a person.
- Audit records (`valxel.audit`) carry ids only; never field values.
- No PHI, tokens or message content in logs, spans, events or error reports.
- Nothing reads a file before its checks pass; uploads land in quarantine.
- Fields are read only through the product's LLM gateway; document content is untrusted data.
- A field the extractor isn't sure of goes to a person's review, never straight out.

## Don't edit

- `src/intake/flags.py` and `src/intake/errors.py`: the platform keeps them exact. Change them in valxel-platform/agentic-sdlc.
- The `valxel` library (audit, events, cohorts, telemetry): a dependency, pinned to one version per
  product in `pyproject.toml`. Change it in valxel-platform/valxel-py.
- `.github/workflows/security.yml`, `.github/scripts/`, `contracts/audit/`, `contracts/events/`:
  managed by the platform.
