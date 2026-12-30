#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p .invites
file=$(mktemp .invites/invite.XXXXXXXX)
trap 'rm -f "$file"' EXIT
bun --env-file=.dev.vars scripts/invite.ts "$1" > "$file"
trap - EXIT
printf 'Private single-use invite saved at %s/%s\n' "$PWD" "$file"
