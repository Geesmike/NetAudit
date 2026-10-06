#!/usr/bin/env bash
# Run the NetAudit test suite (stdlib unittest, no extra deps).
cd "$(dirname "$0")"
PY=./.venv/bin/python
[ -x "$PY" ] || PY=python3
exec "$PY" -m unittest discover -s tests -p 'test_*.py' "$@"
