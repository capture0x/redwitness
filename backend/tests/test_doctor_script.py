"""scripts/doctor.sh against a fake `docker` and `curl` on PATH: each problem a user can have is reported with what to do, and the exit code says
whether anything failed. The script only reads; these tests also check that it never calls a docker command that changes something."""
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GOOD_ENV = ("POSTGRES_PASSWORD=abc123\nREDWITNESS_SCOPE_KEYS=k1:" + "ab" * 32 + "\nREDWITNESS_ADMIN_PASSWORD=pw\n"
            "REDWITNESS_SESSION_SECRET=s\nREDWITNESS_PORT=3999\nANTHROPIC_API_KEY=sk-ant-x\n")
PS_HEALTHY = "db running healthy\nbackend running healthy\nfrontend running healthy\n"

FAKE_DOCKER = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
case "$1 $2" in
  "version --format") echo 28.0.1 ;;
  "compose version") [ -n "${FAKE_NO_COMPOSE:-}" ] && exit 1; echo "${FAKE_COMPOSE:-2.30.0}" ;;
  "compose up") [ -n "${FAKE_OLD_COMPOSE:-}" ] && echo "  --wait   Wait for services" || echo "  --wait-timeout int   Maximum duration" ;;
  "info ") [ -n "${FAKE_NO_DAEMON:-}" ] && exit 1; exit 0 ;;
  "info --format")
    [ -n "${FAKE_NO_DAEMON:-}" ] && exit 1
    case "$3" in *ServerVersion*) echo 28.0.1 ;; *DockerRootDir*) echo "$FAKE_ROOT" ;; esac ;;
  "image inspect") [ -n "${FAKE_IMAGE_CREATED:-}" ] && echo "$FAKE_IMAGE_CREATED" || exit 1 ;;
  "volume ls") [ -n "${FAKE_VOLUME:-}" ] && echo "$FAKE_VOLUME"; exit 0 ;;
  "ps -aq") [ -n "${FAKE_VOLUME:-}" ] && echo c0ffee; exit 0 ;;
  "ps -a") [ -n "${FAKE_VOLUME:-}" ] && printf 'redwitness-db-1\nredwitness-backend-1\n'; exit 0 ;;
  "logs --tail") printf '%b' "${FAKE_BACKEND_LOG:-}" ;;
  "compose -p")
    case "$4" in
      ps) printf '%b' "${FAKE_PS:-}" ;;
      exec) echo "${FAKE_RUNNING_VERSION:-1.0.0}" ;;
      *) echo "unexpected compose call: $*" >&2; exit 99 ;;
    esac ;;
  *) [ "$1" = info ] && { [ -n "${FAKE_NO_DAEMON:-}" ] && exit 1; exit 0; }
     echo "unexpected docker call: $*" >&2; exit 99 ;;
esac
"""
FAKE_CURL = ('#!/usr/bin/env bash\ncase "$*" in *"/api/"*) printf "%s" "${FAKE_API_HTTP:-${FAKE_HTTP:-200}}" ;; '
             '*) printf "%s" "${FAKE_HTTP:-200}" ;; esac\n')
DB_REFUSED = 'psycopg.OperationalError: connection failed: FATAL:  password authentication failed for user "redwitness"\n'


def _exe(path: Path, text: str):
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture
def doctor(tmp_path):
    app = tmp_path / "app"
    (app / "scripts").mkdir(parents=True)
    (app / "frontend").mkdir()
    shutil.copy(ROOT / "scripts" / "doctor.sh", app / "scripts" / "doctor.sh")
    shutil.copy(ROOT / "scripts" / "db-check.sh", app / "scripts" / "db-check.sh")
    (app / "docker-compose.yml").write_text("name: redwitness\n")
    (app / "frontend" / "package.json").write_text('{\n  "name": "x",\n  "version": "1.0.0"\n}\n')
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    _exe(bin_ / "docker", FAKE_DOCKER)
    _exe(bin_ / "curl", FAKE_CURL)
    _exe(bin_ / "df", "#!/usr/bin/env bash\necho 'Filesystem 1M-blocks Used Available Capacity Mounted'\necho \"fake 100000 1000 ${FAKE_FREE_MB:-50000} 1% /\"\n")
    _exe(bin_ / "ss", "#!/usr/bin/env bash\nprintf '%b' \"${FAKE_SS:-}\"\n")
    log = tmp_path / "docker.log"

    def run(env_text=GOOD_ENV, env_mode=0o600, **fake):
        envf = app / ".env"
        if envf.exists():
            envf.unlink()
        if env_text is not None:
            envf.write_text(env_text)
            envf.chmod(env_mode)
        env = {"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(tmp_path), "FAKE_LOG": str(log), "FAKE_ROOT": str(tmp_path), "LANG": "C.UTF-8"}
        env.update({k: v for k, v in fake.items() if v is not None})
        p = subprocess.run(["bash", str(app / "scripts" / "doctor.sh")], capture_output=True, text=True, env=env, timeout=30)
        return p.returncode, p.stdout + p.stderr
    run.log = log
    return run


def test_a_healthy_install_passes(doctor):
    code, out = doctor(FAKE_PS=PS_HEALTHY)
    assert code == 0, out
    assert "✓ backend: running, healthy" in out and "✓ Running version 1.0.0" in out and "Web UI and its API answer on http://localhost:3999" in out
    assert "Everything looks fine." in out or "No problems" in out


def test_it_only_reads(doctor):
    doctor(FAKE_PS=PS_HEALTHY)
    calls = doctor.log.read_text()
    calls = "\n".join(c for c in calls.splitlines() if c != "compose up --help")   # reading the help text changes nothing
    for verb in (" up", " down", " stop", " rm", " build", " pull", " restart", "prune"):
        assert verb not in calls, verb


@pytest.mark.parametrize("fake,expect", [
    ({"FAKE_NO_COMPOSE": "1"}, "Docker Compose v2 is missing"),
    ({"FAKE_COMPOSE": "2.12.0", "FAKE_OLD_COMPOSE": "1"}, "too old"),
    ({"FAKE_NO_DAEMON": "1"}, "Docker daemon is not running|Your user may not use Docker"),   # which one depends on this machine's socket
    ({"FAKE_PS": "db running healthy\nbackend exited \nfrontend running healthy\n"}, "backend: exited"),
    ({"FAKE_PS": "db running healthy\nbackend running unhealthy\nfrontend running healthy\n"}, "backend: unhealthy"),
    ({"FAKE_PS": PS_HEALTHY, "FAKE_HTTP": "502"}, "Web UI does not answer"),
    ({"FAKE_PS": PS_HEALTHY, "FAKE_API_HTTP": "500"}, "but its API does not (HTTP 500): signing in will fail"),
    ({"FAKE_PS": PS_HEALTHY, "FAKE_FREE_MB": "1500"}, "Free disk space for Docker: 1500 MB"),
    ({"FAKE_PS": "", "FAKE_SS": "State Recv-Q Send-Q Local\nLISTEN 0 0 127.0.0.1:3999\n"}, "port 3999 is taken"),
])
def test_each_problem_fails_with_a_fix(doctor, fake, expect):
    code, out = doctor(**fake)
    assert code == 1, out
    assert any(e in out for e in expect.split("|")) and "->" in out, out


@pytest.mark.parametrize("env_text,expect", [
    (None, "No .env"),
    (GOOD_ENV.replace("POSTGRES_PASSWORD=abc123\n", ""), "POSTGRES_PASSWORD is missing"),
    (GOOD_ENV.replace("k1:" + "ab" * 32, "k1:nothex"), "not in the form id:hex"),
    (GOOD_ENV.replace("k1:" + "ab" * 32, "k1:" + "ab" * 32 + ",k2:" + "cd" * 32), "no REDWITNESS_SCOPE_ACTIVE_KEY"),
    (GOOD_ENV + "REDWITNESS_INSECURE_NO_AUTH=1\n", "sign-in is switched off"),
])
def test_configuration_problems_fail(doctor, env_text, expect):
    code, out = doctor(env_text=env_text, FAKE_PS=PS_HEALTHY)
    assert code == 1 and expect in out, out


def test_a_database_from_an_earlier_install_is_named_with_both_ways_out(doctor):
    """A new .env next to the database of an earlier install: the backend restarts with 'password authentication failed'. The doctor says why
    and how to keep the data or start from scratch, instead of 'still starting', and it only reads."""
    ps = "db running healthy\nbackend restarting starting\nfrontend running healthy\n"
    code, out = doctor(FAKE_PS=ps, FAKE_VOLUME="redwitness_pgdata", FAKE_BACKEND_LOG=DB_REFUSED, FAKE_API_HTTP="500")
    assert code == 1, out
    assert "✗ backend: the database refuses the password in .env" in out and "still starting" not in out, out
    assert "copy the earlier install's .env to" in out and "docker rm -f redwitness-backend-1 redwitness-db-1" in out and "docker volume rm redwitness_pgdata" in out, out
    calls = "\n".join(c for c in doctor.log.read_text().splitlines() if c != "compose up --help")   # reading the help text changes nothing
    assert "volume ls" in calls and "logs --tail" in calls
    for verb in (" up", " down", " stop", "rm -f", "volume rm", " build", " pull", " restart", "prune"):
        assert verb not in calls, verb


def test_a_restarting_backend_for_another_reason_keeps_the_plain_message(doctor):
    ps = "db running healthy\nbackend restarting \nfrontend running healthy\n"
    code, out = doctor(FAKE_PS=ps, FAKE_VOLUME="redwitness_pgdata", FAKE_BACKEND_LOG="ValueError: something else\n")
    assert code == 1 and "backend: restarting" in out and "refuses the password" not in out, out
    code, out = doctor(FAKE_PS=ps, FAKE_BACKEND_LOG=DB_REFUSED)            # no database volume at all: nothing to explain
    assert code == 1 and "backend: restarting" in out and "refuses the password" not in out, out


def test_warnings_do_not_fail(doctor):
    code, out = doctor(env_text=GOOD_ENV.replace("ANTHROPIC_API_KEY=sk-ant-x\n", ""), env_mode=0o644, FAKE_PS=PS_HEALTHY, FAKE_RUNNING_VERSION="0.9.0")
    assert code == 0, out
    assert "No judge API key" in out and "can be read by other users" in out and "running backend is version 0.9.0" in out


def test_not_running_with_a_free_port_is_a_warning(doctor):
    code, out = doctor(FAKE_PS="")
    assert code == 0 and "RedWitness is not running" in out and "Port 3999 is free" in out, out


def test_a_stale_docker_host_is_reported(doctor, tmp_path):
    code, out = doctor(FAKE_PS=PS_HEALTHY, DOCKER_HOST=f"unix://{tmp_path}/missing.sock")
    assert "points to a socket that does not exist" in out


def test_no_secret_from_env_is_printed(doctor):
    code, out = doctor(FAKE_PS=PS_HEALTHY)
    for secret in ("abc123", "ab" * 32, "sk-ant-x"):
        assert secret not in out


@pytest.mark.skipif(not shutil.which("shellcheck") and not (Path(os.sys.prefix) / "bin" / "shellcheck").exists(), reason="shellcheck not installed")
def test_shellcheck_is_clean():
    sc = shutil.which("shellcheck") or str(Path(os.sys.prefix) / "bin" / "shellcheck")
    p = subprocess.run([sc, "-S", "warning", str(ROOT / "scripts" / "doctor.sh"), str(ROOT / "scripts" / "db-check.sh"), str(ROOT / "packaging" / "deb" / "redwitness"),
                        str(ROOT / "install.sh")],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stdout


def test_old_images_are_a_warning_with_the_update_command(doctor):
    code, out = doctor(FAKE_PS=PS_HEALTHY, FAKE_IMAGE_CREATED="2020-01-01T00:00:00Z")
    assert code == 0 and "newer security fixes" in out and "./install.sh --yes" in out, out
    code, out = doctor(FAKE_PS=PS_HEALTHY, FAKE_IMAGE_CREATED=__import__("datetime").date.today().isoformat() + "T00:00:00Z")
    assert code == 0 and "Images built 0 days ago" in out, out
