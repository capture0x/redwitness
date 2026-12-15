"""scripts/db-check.sh and its use in install.sh, against a fake `docker` on PATH. A new .env next to the database of an earlier install (a fresh
clone, a deleted .env, or a .deb install next to an ./install.sh one) cannot open that database; the script names the case and both ways out,
and never deletes anything itself."""
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DB_REFUSED = 'psycopg.OperationalError: connection failed: FATAL:  password authentication failed for user "redwitness"\n'

FAKE_DOCKER = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
case "$1 $2" in
  "info ") [ -n "${FAKE_NO_DAEMON:-}" ] && exit 1; exit 0 ;;
  "compose version") echo 2.30.0 ;;
  "volume ls")
    case "$*" in *"com.docker.compose.project=${FAKE_PROJECT:-redwitness}"*) [ -n "${FAKE_VOLUME:-}" ] && echo "$FAKE_VOLUME" ;; esac; exit 0 ;;
  "ps -aq") [ -n "${FAKE_CONTAINERS:-}" ] && echo c0ffee; exit 0 ;;
  "ps -a") [ -n "${FAKE_CONTAINERS:-}" ] && printf '%b' "$FAKE_CONTAINERS"; exit 0 ;;
  "logs --tail") printf '%b' "${FAKE_BACKEND_LOG:-}" ;;
  *) echo "unexpected docker call: $*" >&2; exit 99 ;;
esac
"""


@pytest.fixture
def app(tmp_path):
    a = tmp_path / "app"
    (a / "scripts").mkdir(parents=True)
    for f in ("install.sh", "scripts/db-check.sh", "scripts/init-env.sh", "scripts/setup-wizard.sh"):
        shutil.copy(ROOT / f, a / f)
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "docker").write_text(FAKE_DOCKER)
    (bin_ / "docker").chmod(0o755)
    log = tmp_path / "docker.log"

    def run(*args, **fake):
        env = {"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(tmp_path), "FAKE_LOG": str(log), "LANG": "C.UTF-8"}
        env.update({k: v for k, v in fake.items() if v is not None})
        p = subprocess.run(["bash", *args], cwd=a, capture_output=True, text=True, env=env, timeout=30)
        return p.returncode, p.stdout + p.stderr
    run.dir, run.log = a, log
    return run


def _only_reads(log: Path):
    calls = log.read_text() if log.exists() else ""
    for verb in ("rm ", "volume rm", " down", " stop", " up", " build", " pull", "prune"):
        assert verb not in calls, (verb, calls)


def test_before_says_nothing_without_an_earlier_database(app):
    assert app("scripts/db-check.sh", "before", "redwitness") == (0, "")


def test_before_names_the_earlier_database_and_both_ways_out(app):
    code, out = app("scripts/db-check.sh", "before", "redwitness", "redwitness", FAKE_VOLUME="redwitness_pgdata",
                    FAKE_CONTAINERS="redwitness-db-1\nredwitness-backend-1\n")
    assert code == 1
    assert "database from an earlier install is still on this machine (Docker volume redwitness_pgdata), but there is no .env here" in out
    assert f"copy the earlier install's .env to {app.dir}/.env" in out and "~/.local/share/redwitness/.env" in out
    assert "docker rm -f redwitness-backend-1 redwitness-db-1" in out and "docker volume rm redwitness_pgdata" in out
    assert "then run redwitness again" in out and "DELETES" in out
    assert "\x1b[" not in out                                   # no colour codes when the output is not a terminal
    _only_reads(app.log)


def test_without_containers_only_the_volume_has_to_go(app):
    code, out = app("scripts/db-check.sh", "before", "redwitness", FAKE_VOLUME="redwitness_pgdata")
    assert code == 1 and "docker rm -f" not in out and "docker volume rm redwitness_pgdata" in out and "then run ./install.sh again" in out


def test_another_project_name_is_looked_up_by_its_own_labels(app):
    assert app("scripts/db-check.sh", "before", "rwtest", FAKE_VOLUME="rwtest_pgdata")[0] == 0           # the volume belongs to "redwitness"
    code, out = app("scripts/db-check.sh", "before", "rwtest", FAKE_VOLUME="rwtest_pgdata", FAKE_PROJECT="rwtest")
    assert code == 1 and "docker volume rm rwtest_pgdata" in out


def test_after_explains_only_a_refused_database_password(app):
    base = {"FAKE_VOLUME": "redwitness_pgdata", "FAKE_CONTAINERS": "redwitness-backend-1\n"}
    assert app("scripts/db-check.sh", "after", "redwitness", **base, FAKE_BACKEND_LOG="ValueError: another problem\n") == (0, "")
    code, out = app("scripts/db-check.sh", "after", "redwitness", **base, FAKE_BACKEND_LOG=DB_REFUSED)
    assert code == 1 and "The database refused the password in .env (POSTGRES_PASSWORD)" in out and "docker volume rm redwitness_pgdata" in out
    assert app("scripts/db-check.sh", "after", "redwitness", FAKE_BACKEND_LOG=DB_REFUSED) == (0, "")     # no database volume: nothing to explain
    _only_reads(app.log)


def test_without_docker_access_or_with_a_wrong_mode_it_does_nothing(app):
    assert app("scripts/db-check.sh", "before", "redwitness", FAKE_NO_DAEMON="1", FAKE_VOLUME="redwitness_pgdata") == (0, "")
    code, out = app("scripts/db-check.sh", "sideways", "redwitness")
    assert code == 2 and "usage" in out


def test_install_stops_before_writing_a_new_env_next_to_an_earlier_database(app):
    code, out = app("install.sh", "--yes", FAKE_VOLUME="redwitness_pgdata", FAKE_CONTAINERS="redwitness-db-1\n")
    assert code == 1 and "there is no .env here" in out and "then run ./install.sh again" in out, out
    assert not (app.dir / ".env").exists()                      # nothing was written: the next run asks the same question
    _only_reads(app.log)


def test_install_with_an_existing_env_or_no_earlier_database_goes_on(app):
    code, out = app("install.sh", "--no-start")
    assert code == 0 and (app.dir / ".env").exists() and "Prepared .env" in out, out
    (app.dir / ".env").unlink()
    code, out = app("install.sh", "--no-start", FAKE_VOLUME="redwitness_pgdata", COMPOSE_PROJECT_NAME="other")   # another project's database
    assert code == 0 and (app.dir / ".env").exists(), out
    code, out = app("install.sh", "--no-start", FAKE_VOLUME="redwitness_pgdata")      # .env exists now: an upgrade, not a new install
    assert code == 0 and "earlier install" not in out, out


CRLF_FIX = "git rm -rq --cached . && git reset -q --hard"


def test_install_explains_windows_line_ends_left_by_an_old_clone(app):
    # A Git for Windows clone from before .gitattributes keeps CRLF in every file a later "git pull" did not change (init-env.sh, setup-wizard.sh):
    # without this check the installer stopped with "bash\r: No such file or directory".
    wizard = app.dir / "scripts" / "setup-wizard.sh"
    wizard.write_bytes(wizard.read_bytes().replace(b"\n", b"\r\n"))
    code, out = app("install.sh", "--yes")
    assert code == 1 and "Windows (CRLF) line ends" in out and CRLF_FIX in out and "keeps your .env" in out, out
    assert not (app.dir / ".env").exists() and not app.log.exists()      # stopped before Docker, .env or any script ran


def test_install_finds_crlf_in_other_files_through_git(app):
    def git(*a):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(app.dir), *a], check=True, capture_output=True)
    (app.dir / ".gitattributes").write_text("* text=auto eol=lf\n")
    (app.dir / "Dockerfile").write_text("FROM scratch\n")
    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "x")
    code, out = app("install.sh", "--no-start")                            # LF everywhere: no false alarm
    assert code == 0 and "CRLF" not in out, out
    (app.dir / ".env").unlink()
    (app.dir / "Dockerfile").write_bytes(b"FROM scratch\r\n")               # the scripts are fine, a build file is not
    code, out = app("install.sh", "--no-start")
    assert code == 1 and CRLF_FIX in out and not (app.dir / ".env").exists(), out


def test_the_scripts_are_executable_in_git():
    out = subprocess.run(["git", "ls-files", "-s", "scripts/db-check.sh", "install.sh"], cwd=ROOT, capture_output=True, text=True).stdout
    if not out.strip():
        pytest.skip("not tracked yet")
    assert all(line.startswith("100755") for line in out.splitlines()), out
    assert stat.S_IXUSR & (ROOT / "scripts" / "db-check.sh").stat().st_mode
