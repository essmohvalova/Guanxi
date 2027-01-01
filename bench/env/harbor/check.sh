#!/usr/bin/env bash
# Только установка и диагностика. Задания и контейнеры не запускаются.
set -euo pipefail
unset CDPATH
cd "$(dirname "$0")"
[[ $(uname -sm) == "Linux x86_64" ]] || { echo "Requires Linux x86_64" >&2; exit 1; }
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
unset VIRTUAL_ENV PYTHONPATH PYTHONHOME
export PYTHONNOUSERSITE=1
git rev-parse HEAD
uname -smr
grep '^PRETTY_NAME=' /etc/os-release
nproc
free -b
df -B1 --output=size,avail . "$work"
# Не выводим контекст, endpoint или сообщения соединения в публичный лог.
# Проверяем оба источника адреса и закрепляем сокет для последующих команд.
if [[ -n ${DOCKER_CONTEXT:-} || -z ${DOCKER_HOST:-} ]]; then
  endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null) || {
    echo "Cannot inspect local Docker context" >&2
    exit 1
  }
else
  endpoint=$DOCKER_HOST
fi
[[ "$endpoint" == unix:///* && "${DOCKER_HOST:-$endpoint}" == unix:///* ]] || {
  echo "Requires a local Docker Unix socket" >&2
  exit 1
}
unset DOCKER_CONTEXT
export DOCKER_HOST="$endpoint"
echo "Docker server (local Unix socket)"
engine=$(docker info --format '{{.OSType}}/{{.Architecture}}' 2>/dev/null) || {
  echo "Docker server unavailable" >&2
  exit 1
}
case "$engine" in
  linux/x86_64|linux/amd64) ;;
  *) echo "Requires Linux amd64 Docker server" >&2; exit 1 ;;
esac
compose=$(docker compose version --short 2>/dev/null) || {
  echo "Docker Compose unavailable (requires >= 2)" >&2
  exit 1
}
[[ $compose =~ ^v?([0-9]+)\. && ${BASH_REMATCH[1]} -ge 2 ]] || {
  echo "Requires Compose >= 2" >&2
  exit 1
}
echo "Docker $engine, Compose $compose"
docker version --format '{{.Client.Version}} / {{.Server.Version}}' 2>/dev/null
docker info --format 'CPU={{.NCPU}} RAM={{.MemTotal}}' 2>/dev/null
# Диагностика установщиков может содержать пути, URL индексов и параметры прокси.
private_step() {
  local label=$1
  shift
  "$@" > "$work/step.log" 2>&1 || {
    echo "$label failed" >&2
    exit 1
  }
  echo "$label OK"
}
private_step "uv bootstrap" python3 -m pip install --isolated --no-deps --only-binary=:all: --require-hashes \
  --target "$work/tools" -r uv-bootstrap.txt
uv_bin="$work/tools/bin/uv"
private_step "uv 0.14.0 CLI" "$uv_bin" --version
for pass in 1 2; do
  export UV_CACHE_DIR="$work/cache-$pass" UV_PROJECT_ENVIRONMENT="$work/venv-$pass"
  export UV_PYTHON_INSTALL_DIR="$work/python-$pass"
  private_step "sync $pass" "$uv_bin" sync --locked --managed-python --no-build
  py="$UV_PROJECT_ENVIRONMENT/bin/python"
  private_step "pip check $pass" "$uv_bin" pip check --python "$py"
  private_step "CPython 3.12.16 / Harbor 0.32.0 / TrialResult $pass" "$py" -I - <<'PY'
import sys
from importlib.metadata import version
from harbor.models.trial.result import TrialResult

if sys.version_info[:3] != (3, 12, 16) or version("harbor") != "0.32.0":
    sys.exit("Unexpected CPython or Harbor")
print(sys.version, version("harbor"), TrialResult.__name__)
PY
  private_step "Harbor CLI $pass" "$UV_PROJECT_ENVIRONMENT/bin/harbor" --version
  "$uv_bin" pip freeze --python "$py" > "$work/packages-$pass" 2>"$work/step.log" || {
    echo "Package inventory failed" >&2
    exit 1
  }
  wc -l < "$work/packages-$pass"
done
cmp -s "$work/packages-1" "$work/packages-2" || {
  echo "Installed package lists differ" >&2
  exit 1
}
sha256sum uv.lock
(cd "$work" && sha256sum packages-1)
