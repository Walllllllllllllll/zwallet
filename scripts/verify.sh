#!/usr/bin/env bash
# Local verification: compile, full test suite, version consistency, stray-secret check.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 -m compileall -q zwallet tests scripts
python3 -m unittest discover -s tests

python3 - <<'PY'
import pathlib
import tomllib

import zwallet

project = tomllib.loads(pathlib.Path("pyproject.toml").read_text(encoding="utf-8"))
version = project["project"]["version"]
assert zwallet.__version__ == version, (zwallet.__version__, version)
print(f"version OK: {version}")
PY

# Vaults, plaintext seeds and signer sockets must never live in the repository.
stray="$(find . -maxdepth 3 \( -name 'wallet*.json' -o -name 'seed*.txt' -o -name '*.sock' \) -print)"
if [ -n "$stray" ]; then
  echo "refusing: vault/seed/socket files found in repository:" >&2
  echo "$stray" >&2
  exit 1
fi

if [ -f requirements.lock ]; then
  echo "dependency lock: $(grep -c -- '--hash' requirements.lock) hashes"
fi

echo "verify OK"
