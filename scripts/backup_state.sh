#!/usr/bin/env bash
# Back up the private monetization/state workspace outside the public repo.
# Usage: bash scripts/backup_state.sh
set -euo pipefail

src="/home/wall/seek-money/docs/monetization"
dest="/home/wall/.seek-money-backup"
ts="$(date +%Y%m%d-%H%M%S)"

if [ ! -d "$src" ]; then
  echo "missing source: $src" >&2
  exit 1
fi

mkdir -p "$dest"
tar -czf "$dest/monetization-$ts.tar.gz" -C "$(dirname "$src")" "$(basename "$src")"

# Keep the newest 14 snapshots.
ls -1t "$dest"/monetization-*.tar.gz 2>/dev/null | tail -n +15 | xargs -r rm --

echo "backup: $dest/monetization-$ts.tar.gz"
