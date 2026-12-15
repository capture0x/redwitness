#!/usr/bin/env bash
# RedWitness installer: checks Docker, creates .env with random secrets, asks for the judge key, then builds and starts the whole stack.
#   ./install.sh                interactive
#   ./install.sh --yes          no questions (reads ANTHROPIC_API_KEY / REDWITNESS_PORT from the environment)
#   ./install.sh --sandbox      also start the isolated sandbox runner
#   ./install.sh --browser      also start the browser runner (chatbots on a web page)
#   ./install.sh --demo         also start a fake vulnerable chatbot to try RedWitness without any API key
#   ./install.sh --no-start     prepare .env only
set -euo pipefail
cd "$(dirname "$0")"

START=1; PASS=()
for a in "$@"; do
  case "$a" in
    --no-start) START=0 ;;
    -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) PASS+=("$a") ;;
  esac
done

red()  { printf '\033[31m%s\033[0m\n' "$*" >&2; }
bold() { printf '\033[1m%s\033[0m\n' "$*"; }
die()  { red "$*"; exit 1; }

bold "RedWitness installer"
# A clone made by Git for Windows before v1.9.0 has Windows (CRLF) line ends, and "git pull" rewrites only the files that changed since then:
# the other scripts stop with "bash\r: No such file or directory". Say how to fix it instead (nothing is changed here).
if grep -l $'\r' scripts/*.sh >/dev/null 2>&1 || { [ -d .git ] && git ls-files --eol 2>/dev/null | grep 'w/crlf' >/dev/null; }; then
  red "Files in this folder have Windows (CRLF) line ends, from a clone made by Git for Windows; the scripts cannot run with them."
  red "  Fix them once, in this folder (keeps your .env; undoes changes you made to RedWitness's own files):"
  red "      git rm -rq --cached . && git reset -q --hard"
  red "  then run ./install.sh again."
  exit 1
fi
if [ "$START" = 1 ]; then
  command -v docker >/dev/null 2>&1 || die "Docker is not installed. Install Docker Engine or Docker Desktop first: https://docs.docker.com/get-docker/"
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is missing. Update Docker, or install the compose plugin: https://docs.docker.com/compose/install/"
  docker info >/dev/null 2>&1 || die "Cannot reach the Docker daemon. Start Docker, or add your user to the docker group, then run this again."
fi

NEW_ENV=0; [ -e .env ] || NEW_ENV=1
# A new .env next to a database from an earlier install (a fresh clone, a deleted .env, or a .deb install) cannot open that database: say so now
[ "$NEW_ENV" = 0 ] || ./scripts/db-check.sh before "${COMPOSE_PROJECT_NAME:-redwitness}" "${REDWITNESS_RERUN:-./install.sh}" || exit 1
export REDWITNESS_INSTALLER=1
./scripts/init-env.sh | sed 's/^/  /'
./scripts/setup-wizard.sh "${PASS[@]+"${PASS[@]}"}"

PORT="$(grep -E '^REDWITNESS_PORT=' .env | tail -n1 | cut -d= -f2-)"; PORT="${PORT:-3000}"
if [ "$START" = 0 ]; then
  echo "Prepared .env. Start later with: docker compose up -d --build"
  exit 0
fi

if command -v ss >/dev/null 2>&1 && ss -ltn 2>/dev/null | awk '{print $4}' | grep -E "[:.]${PORT}\$" >/dev/null; then
  if ! docker compose ps --status running 2>/dev/null | grep frontend >/dev/null; then
    die "Port ${PORT} is already in use. Choose another with ./install.sh --port 3100 (or set REDWITNESS_PORT in .env)."
  fi
fi

# Newest base images and database image, so the build includes the security fixes published since they were first downloaded.
# Without network access the images already on this machine are used.
bold "Getting the latest base images (security fixes)..."
docker compose pull --ignore-buildable --quiet || red "Could not download newer images; using the ones on this machine."
bold "Building and starting (the first build takes a few minutes)..."
docker compose build --pull || { red "Could not check for newer base images; building with the ones on this machine."; docker compose build; } || die "The build failed. For a checklist, run: ./scripts/doctor.sh"
if ! docker compose up -d --wait --wait-timeout 420; then
  ./scripts/db-check.sh after "${COMPOSE_PROJECT_NAME:-redwitness}" ./install.sh || exit 1
  red "Something did not become healthy. Last lines of each service:"
  docker compose ps
  docker compose logs --tail 20
  red "For a checklist of what is wrong and how to fix it, run: ./scripts/doctor.sh"
  die "Fix the problem above and run ./install.sh again (nothing was lost; .env is kept)."
fi

echo
bold "RedWitness is running: http://localhost:${PORT}"
if [ -n "${SSH_CONNECTION:-}" ]; then     # installed on a server over SSH: the UI listens on that server's loopback only
  echo "  You are connected over SSH: the UI listens on this machine only. On your own computer run"
  echo "    ssh -L ${PORT}:127.0.0.1:${PORT} ${USER:-you}@$(echo "$SSH_CONNECTION" | awk '{print $3}')"
  echo "  and open http://localhost:${PORT} there. To open it to other machines for good, see 'Deployment security' in README.md."
fi
if [ "$NEW_ENV" = 1 ]; then
  echo "  Username : admin"
  echo "  Password : $(grep -E '^REDWITNESS_ADMIN_PASSWORD=' .env | cut -d= -f2-)   (first sign-in only; change it on the Users page)"
fi
echo "  Back up REDWITNESS_SCOPE_KEYS in .env: without it, signed scopes can no longer be verified."
grep -qE '^ANTHROPIC_API_KEY=.+|^OPENAI_API_KEY=.+' .env || echo "  No judge key yet: add ANTHROPIC_API_KEY to .env, run 'docker compose up -d', then open Settings."
echo "  The Getting started panel on the dashboard takes you through the first scan."
if grep -qE '^COMPOSE_PROFILES=.*demo' .env; then echo "  Demo target is on: press 'Try the demo' on the dashboard to scan it without any API key."; fi
