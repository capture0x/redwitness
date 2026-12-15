#!/usr/bin/env bash
# RedWitness doctor: checks this machine and the running stack, and says what to do about each problem.
# Run it from the RedWitness folder (./scripts/doctor.sh) or as 'redwitness doctor'. It only reads: it changes nothing and sends nothing
# outside this machine. Exit code: 0 when nothing failed (warnings allowed), 1 when at least one check failed.
#   ./scripts/doctor.sh                 all checks
#   REDWITNESS_PROJECT=name ./scripts/doctor.sh    a stack started under another compose project name (COMPOSE_PROJECT_NAME is read too)
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PROJECT="${REDWITNESS_PROJECT:-${COMPOSE_PROJECT_NAME:-redwitness}}"
FAILS=0; WARNS=0
if [ -t 1 ]; then G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; B=$'\033[1m'; N=$'\033[0m'; else G=; Y=; R=; B=; N=; fi
ok()   { printf '  %s✓%s %s\n' "$G" "$N" "$1"; }
warn() { printf '  %s!%s %s\n' "$Y" "$N" "$1"; [ -n "${2:-}" ] && printf '      -> %s\n' "$2"; WARNS=$((WARNS + 1)); }
fail() { printf '  %s✗%s %s\n' "$R" "$N" "$1"; [ -n "${2:-}" ] && printf '      -> %s\n' "$2"; FAILS=$((FAILS + 1)); }
head_() { printf '\n%s%s%s\n' "$B" "$1" "$N"; }
envval() { grep -E "^$1=" .env 2>/dev/null | tail -n1 | cut -d= -f2-; }

# How to get Docker Engine and Compose v2 on this system. Ubuntu's and Debian's "docker-compose" package is the old v1 (no "docker compose"),
# and Debian 12 has no Compose v2 package at all, so a generic "apt install docker-compose" would install something that does not work.
docker_hint() {
  local id="" like="" ver=""
  if [ -r /etc/os-release ]; then
    id="$(. /etc/os-release && echo "${ID:-}")"; like="$(. /etc/os-release && echo "${ID_LIKE:-}")"; ver="$(. /etc/os-release && echo "${VERSION_ID:-}")"
  fi
  case " $id $like " in
    *" kali "*|*" parrot "*) echo "sudo apt install docker.io docker-compose" ;;
    *" ubuntu "*) echo "sudo apt install docker.io docker-compose-v2" ;;
    *" debian "*)
      if [ "$id" = debian ] && [[ "${ver%%.*}" =~ ^[0-9]+$ ]] && [ "${ver%%.*}" -le 12 ]; then
        echo "Debian $ver has no Compose v2 package: install Docker Engine with docker-compose-plugin from Docker's repository: https://docs.docker.com/engine/install/debian/"
      else echo "sudo apt install docker.io docker-compose   (check afterwards that 'docker compose version' shows 2.x)"; fi ;;
    *) echo "Install Docker Engine (or Docker Desktop) with Compose v2: https://docs.docker.com/get-docker/" ;;
  esac
}
compose_v1_note() { command -v docker-compose >/dev/null 2>&1 && ! docker compose version >/dev/null 2>&1 && echo " (the 'docker-compose' installed here is the old v1; RedWitness needs v2, which is used as 'docker compose')"; true; }

VERSION="$(cat .installed-version 2>/dev/null || cat VERSION 2>/dev/null || grep -m1 -oE '"version": *"[^"]+"' frontend/package.json 2>/dev/null | cut -d'"' -f4)"
VERSION="${VERSION:-unknown}"
# The same advice in the words of how RedWitness was installed: the .deb workspace has .installed-version, an install.sh folder does not
if [ -e .installed-version ]; then APPLY="redwitness restart"; START="redwitness"; UPDATE="redwitness update"; LOGS="redwitness logs"
else APPLY="docker compose up -d"; START="./install.sh (or docker compose up -d)"; UPDATE="./install.sh --yes"; LOGS="docker compose -p $PROJECT logs --tail 50"; fi
printf '%sRedWitness doctor%s  (version %s, folder %s)\n' "$B" "$N" "$VERSION" "$PWD"

# ------------------------------------------------------------------ machine
head_ "Machine"
OS="$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || uname -s)"
ARCH="$(uname -m)"
ok "$OS, $ARCH, kernel $(uname -r)"
case "$ARCH" in x86_64|amd64|aarch64|arm64) ;; *) warn "Architecture $ARCH is not tested" "RedWitness is tested on x86_64 and arm64." ;; esac
MEM_MB="$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
if [ "$MEM_MB" -eq 0 ]; then warn "Could not read the memory size"
elif [ "$MEM_MB" -lt 2048 ]; then fail "Memory: ${MEM_MB} MB" "At least 2 GB is needed (4 GB recommended); the first build needs the most."
elif [ "$MEM_MB" -lt 4096 ]; then warn "Memory: ${MEM_MB} MB" "4 GB is recommended, especially with the browser runner."
else ok "Memory: ${MEM_MB} MB"; fi

# ------------------------------------------------------------------ docker
head_ "Docker"
if [ -n "${DOCKER_HOST:-}" ] && [[ "$DOCKER_HOST" == unix://* ]] && [ ! -S "${DOCKER_HOST#unix://}" ]; then
  if [ -S /var/run/docker.sock ]; then
    warn "DOCKER_HOST=$DOCKER_HOST points to a socket that does not exist; using /var/run/docker.sock" "Remove DOCKER_HOST from your shell profile (it is often left by podman or rootless Docker)."
    export DOCKER_HOST=unix:///var/run/docker.sock
  else
    fail "DOCKER_HOST=$DOCKER_HOST points to a socket that does not exist" "Unset DOCKER_HOST, or start the Docker it points to."
  fi
fi
DOCKER_OK=0
if ! command -v docker >/dev/null 2>&1; then
  fail "Docker is not installed" "$(docker_hint)"
else
  DV="$(docker version --format '{{.Client.Version}}' 2>/dev/null || docker --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)"
  ok "Docker client ${DV:-unknown}"
  CV="$(docker compose version --short 2>/dev/null)"
  if [ -z "$CV" ]; then fail "Docker Compose v2 is missing$(compose_v1_note)" "$(docker_hint)"
  elif docker compose up --help 2>/dev/null | grep -- '--wait-timeout' >/dev/null; then ok "Docker Compose ${CV#v}"
  else fail "Docker Compose ${CV#v} is too old: it has no 'up --wait-timeout', which RedWitness uses to start" "$(docker_hint)"; fi
  if docker info >/dev/null 2>&1; then
    DOCKER_OK=1
    SV="$(docker info --format '{{.ServerVersion}}' 2>/dev/null)"
    ok "Docker daemon ${SV} is reachable"
    ROOT="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null)"
    FREE_MB="$(df -Pm "${ROOT:-/var/lib/docker}" 2>/dev/null | awk 'NR==2 {print $4}')"
    [ -z "$FREE_MB" ] && FREE_MB="$(df -Pm / | awk 'NR==2 {print $4}')"
    if [ "${FREE_MB:-0}" -lt 3072 ]; then fail "Free disk space for Docker: ${FREE_MB} MB" "At least 3 GB is needed for the images and the first build: docker system prune frees unused images."
    elif [ "${FREE_MB:-0}" -lt 8192 ]; then warn "Free disk space for Docker: ${FREE_MB} MB" "8 GB or more is recommended (images, database, reports)."
    else ok "Free disk space for Docker: $((FREE_MB / 1024)) GB"; fi
  elif [ -S /var/run/docker.sock ] && [ ! -w /var/run/docker.sock ]; then
    fail "Your user may not use Docker" "sudo usermod -aG docker \$USER, then log out and back in (or run: newgrp docker)."
  else
    fail "The Docker daemon is not running" "sudo systemctl enable --now docker   (Docker Desktop: start the app)"
  fi
fi

# ------------------------------------------------------------------ configuration
head_ "Configuration (.env)"
if [ ! -e .env ]; then
  fail "No .env in $PWD" "Run ./install.sh (or 'redwitness') once: it creates .env with random secrets."
else
  MODE="$(stat -c '%a' .env 2>/dev/null || stat -f '%Lp' .env 2>/dev/null)"
  if [ "$MODE" = 600 ] || [ "$MODE" = 400 ]; then ok ".env exists, readable only by you"
  else warn ".env can be read by other users (mode $MODE)" "chmod 600 .env"; fi
  for k in POSTGRES_PASSWORD REDWITNESS_SCOPE_KEYS REDWITNESS_ADMIN_PASSWORD REDWITNESS_SESSION_SECRET; do
    [ -n "$(envval "$k")" ] || fail "$k is missing in .env" "Restore it from your backup. A new value for REDWITNESS_SCOPE_KEYS makes every signed scope unusable."
  done
  KEYS="$(envval REDWITNESS_SCOPE_KEYS)"
  if [ -n "$KEYS" ]; then
    BAD=0
    IFS=',' read -ra PARTS <<< "$KEYS"
    for p in "${PARTS[@]}"; do
      p="${p// /}"; hex="${p#*:}"
      { [[ "$p" == *:* ]] && [[ "$hex" =~ ^[0-9a-fA-F]+$ ]] && [ "${#hex}" -ge 64 ]; } || BAD=1
    done
    if [ "$BAD" = 1 ]; then fail "REDWITNESS_SCOPE_KEYS is not in the form id:hex (at least 32 bytes each)" "Restore it from your backup; the backend refuses to start with a malformed key."
    else ok "Scope signing key present (${#PARTS[@]} key$([ "${#PARTS[@]}" -gt 1 ] && echo s)); keep a backup of it"; fi
    if [ "${#PARTS[@]}" -gt 1 ] && [ -z "$(envval REDWITNESS_SCOPE_ACTIVE_KEY)" ]; then
      fail "Several signing keys and no REDWITNESS_SCOPE_ACTIVE_KEY" "Set REDWITNESS_SCOPE_ACTIVE_KEY to the id of the key that signs new scopes."
    fi
  fi
  JUDGE_VARS="$(grep -E '^[A-Z][A-Z0-9_]*_API_KEY=.+' .env | cut -d= -f1 | paste -sd' ' -)"
  if [ -n "$JUDGE_VARS" ]; then ok "API key variables set: $JUDGE_VARS"
  else warn "No judge API key in .env" "Add ANTHROPIC_API_KEY (or another *_API_KEY) to .env, then: $APPLY. The demo works without one."; fi
  [ "$(envval REDWITNESS_INSECURE_NO_AUTH)" = 1 ] && fail "REDWITNESS_INSECURE_NO_AUTH=1: sign-in is switched off" "Remove it from .env; it is for development only."
  PROFILES="$(envval COMPOSE_PROFILES)"
  ok "Optional services: ${PROFILES:-none}"
fi
PORT="$(envval REDWITNESS_PORT)"; PORT="${PORT:-3000}"

# ------------------------------------------------------------------ stack
head_ "Running stack (compose project '$PROJECT')"
RUNNING=""
if [ "$DOCKER_OK" = 1 ] && [ -e docker-compose.yml ]; then
  RUNNING="$(docker compose -p "$PROJECT" ps --format '{{.Service}} {{.State}} {{.Health}}' 2>/dev/null)"
fi
if [ "$DOCKER_OK" != 1 ]; then
  warn "Skipped: Docker is not reachable"
elif [ -z "$RUNNING" ]; then
  if command -v ss >/dev/null 2>&1 && ss -ltn 2>/dev/null | awk '{print $4}' | grep -E "[:.]${PORT}\$" >/dev/null; then
    fail "RedWitness is not running and port $PORT is taken by another program" "Choose another port: ./install.sh --port 3100 (or REDWITNESS_PORT in .env), or stop that program."
  else
    warn "RedWitness is not running" "Start it with: $START. Port $PORT is free."
  fi
else
  # The usual reason for a backend that keeps restarting after a reinstall: a new .env next to the database of an earlier install
  DBMSG=""
  if ! printf '%s\n' "$RUNNING" | awk '$1=="backend" && $2=="running" && ($3=="" || $3=="healthy")' | grep . >/dev/null && [ -x scripts/db-check.sh ]; then
    DBMSG="$(./scripts/db-check.sh after "$PROJECT" "$START" 2>&1 || true)"
  fi
  for svc in db backend frontend; do
    line="$(printf '%s\n' "$RUNNING" | awk -v s="$svc" '$1==s')"
    state="$(echo "$line" | awk '{print $2}')"; health="$(echo "$line" | awk '{print $3}')"
    if [ "$svc" = backend ] && [ -n "$DBMSG" ]; then fail "backend: the database refuses the password in .env" "$(printf '%s\n' "$DBMSG" | sed '1!s/^/       /')"
    elif [ -z "$line" ]; then fail "$svc: not created" "docker compose up -d --build"
    elif [ "$state" != running ]; then fail "$svc: $state" "See why: $LOGS $svc"
    elif [ -n "$health" ] && [ "$health" != healthy ]; then
      if [ "$health" = starting ]; then warn "$svc: still starting" "Wait a minute and run the doctor again."
      else fail "$svc: $health" "See why: $LOGS $svc"; fi
    else ok "$svc: running${health:+, $health}"; fi
  done
  for svc in sandbox-runner browser-runner demo-target; do
    line="$(printf '%s\n' "$RUNNING" | awk -v s="$svc" '$1==s')"
    [ -z "$line" ] && continue
    state="$(echo "$line" | awk '{print $2}')"
    if [ "$state" = running ]; then ok "$svc: running"; else warn "$svc: $state" "$LOGS $svc"; fi
  done
  if printf '%s\n' "$RUNNING" | awk '$1=="backend" && $2=="running"' | grep . >/dev/null; then
    BV="$(docker compose -p "$PROJECT" exec -T backend python -c 'import json,urllib.request;print(json.load(urllib.request.urlopen("http://127.0.0.1:8000/openapi.json",timeout=5))["info"]["version"])' 2>/dev/null)"
    if [ -z "$BV" ]; then warn "Could not read the running version from the backend"
    elif [ "$VERSION" != unknown ] && [ "$BV" != "$VERSION" ]; then warn "The running backend is version $BV, these files are $VERSION" "Apply them: $UPDATE"
    else ok "Running version $BV"; fi
  fi
  BUILT="$(docker image inspect --format '{{.Created}}' "${PROJECT}-backend" 2>/dev/null | cut -c1-10)"
  if [ -n "$BUILT" ] && BUILT_S="$(date -d "$BUILT" +%s 2>/dev/null)"; then
    AGE=$(( ($(date +%s) - BUILT_S) / 86400 ))
    if [ "$AGE" -gt 45 ]; then warn "The images were built $AGE days ago: newer security fixes for their system packages are not in them" "Rebuild with the latest fixes: $UPDATE"
    else ok "Images built $AGE day$([ "$AGE" = 1 ] || echo s) ago"; fi
  fi
  CODE="$(curl -s -o /dev/null -m 5 -w '%{http_code}' "http://127.0.0.1:${PORT}/login" 2>/dev/null || true)"
  if [ "$CODE" = 200 ]; then
    # The sign-in page comes from the frontend alone; the API behind it must answer too, or nobody can sign in
    ACODE="$(curl -s -o /dev/null -m 5 -w '%{http_code}' "http://127.0.0.1:${PORT}/api/auth/status" 2>/dev/null || true)"
    if [ "$ACODE" = 200 ]; then ok "Web UI and its API answer on http://localhost:${PORT}"
    else fail "The web UI answers on http://localhost:${PORT}, but its API does not (HTTP ${ACODE:-none}): signing in will fail" "See why: $LOGS backend"; fi
  elif command -v curl >/dev/null 2>&1; then fail "Web UI does not answer on http://localhost:${PORT} (HTTP ${CODE:-none})" "$LOGS frontend"
  else warn "curl is not installed: the web UI was not checked"; fi
fi

# ------------------------------------------------------------------ summary
echo
if [ "$FAILS" -gt 0 ]; then printf '%s%d problem(s)%s, %d warning(s). Fix the items marked ✗ above.\n' "$R" "$FAILS" "$N" "$WARNS"
elif [ "$WARNS" -gt 0 ]; then printf '%sNo problems%s, %d warning(s).\n' "$G" "$N" "$WARNS"
else printf '%sEverything looks fine.%s\n' "$G" "$N"; fi
echo "Reporting a problem? Attach this output and Settings -> Download diagnostics (admin). Neither holds your keys."
[ "$FAILS" -eq 0 ]
