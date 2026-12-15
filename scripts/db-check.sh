#!/usr/bin/env bash
# The database (the Docker volume <project>_pgdata) opens only with the POSTGRES_PASSWORD it was created with. A new .env has a new random
# password: a fresh clone after the folder was deleted, a deleted .env, or a .deb install next to an ./install.sh one (both use the project
# name "redwitness", so they share the volume). The backend then fails at every start with "password authentication failed".
# This script recognises that case and says what to do. It never deletes anything itself.
#   scripts/db-check.sh before <project> [rerun]   before a new .env is written: is a database from an earlier install there?   exit 1 = yes
#   scripts/db-check.sh after <project> [rerun]    after a failed start: did the database refuse the password in .env?         exit 1 = yes
# <rerun> is the command named in the advice (default ./install.sh). Without Docker access it says nothing and exits 0.
set -uo pipefail
MODE="${1:-}"; P="${2:-redwitness}"; RERUN="${3:-./install.sh}"
case "$MODE" in before|after) ;; *) echo "usage: $0 before|after <project> [rerun command]" >&2; exit 2 ;; esac
docker info >/dev/null 2>&1 || exit 0
VOL="$(docker volume ls -q --filter "label=com.docker.compose.project=$P" --filter "label=com.docker.compose.volume=pgdata" 2>/dev/null | head -n1)"
[ -n "$VOL" ] || exit 0

if [ "$MODE" = after ]; then
  CID="$(docker ps -aq --filter "label=com.docker.compose.project=$P" --filter "label=com.docker.compose.service=backend" 2>/dev/null | head -n1)"
  [ -n "$CID" ] || exit 0
  docker logs --tail 200 "$CID" 2>&1 | grep 'password authentication failed' >/dev/null || exit 0
fi

NAMES="$(docker ps -a --filter "label=com.docker.compose.project=$P" --format '{{.Names}}' 2>/dev/null | sort | tr '\n' ' ')"
if [ -t 2 ]; then red() { printf '\033[31m%s\033[0m\n' "$*" >&2; }; else red() { printf '%s\n' "$*" >&2; }; fi
if [ "$MODE" = before ]; then
  red "A RedWitness database from an earlier install is still on this machine (Docker volume $VOL), but there is no .env here."
  red "That database opens only with the passwords in the earlier install's .env, so a new .env cannot use it."
else
  red "The database refused the password in .env (POSTGRES_PASSWORD): it was created by an earlier install with another .env (Docker volume $VOL)."
fi
{
  echo "  To keep the earlier data: copy the earlier install's .env to $PWD/.env (an ./install.sh install keeps it in its folder,"
  echo "  a .deb install in ~/.local/share/redwitness/.env), then run $RERUN again."
  echo "  To start from scratch instead (this DELETES every earlier finding, user and setting):"
  [ -n "${NAMES// /}" ] && echo "      docker rm -f ${NAMES% }"
  echo "      docker volume rm $VOL"
  echo "  then run $RERUN again."
} >&2
exit 1
