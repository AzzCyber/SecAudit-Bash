#!/usr/bin/env bash
# Safe checks only: do not execute the audit body.
set -eu
cd "$(dirname "$0")/.."
bash -n secaudit-AzzCyber.sh
help_text=$(bash secaudit-AzzCyber.sh -h)
for expected in 'Usage: secaudit-AzzCyber.sh' '-h' '-d' '-v' '-f URL' '-S PATH' '-A PATH'; do
  grep -Fq -- "$expected" <<< "$help_text" || { printf 'Missing help text: %s\n' "$expected" >&2; exit 1; }
done
printf 'PASS: Bash syntax and usage/help checks. No audit was performed.\n'
