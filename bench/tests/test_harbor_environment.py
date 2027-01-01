"""Проверки #66 без установки движка, Docker и сетевых вызовов."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
import re
import tomllib
import unittest

BENCH = Path(__file__).resolve().parents[1]
ENV = BENCH / "env/harbor"


def read(path):
    return tomllib.loads(path.read_text(encoding="utf-8"))


class HarborEnvironment(unittest.TestCase):
    def test_isolated_pins(self):
        base = read(BENCH / "pyproject.toml")["project"]
        self.assertEqual(base["requires-python"], ">=3.11")
        self.assertFalse(base.get("dependencies"))
        project = read(ENV / "pyproject.toml")
        self.assertEqual(project["project"]["dependencies"], ["harbor==0.32.0"])
        self.assertEqual(project["project"]["requires-python"], "==3.12.16")
        self.assertEqual((ENV / ".python-version").read_text().strip(), "3.12.16")
        self.assertEqual(project["tool"]["uv"]["required-version"], "==0.14.0")
        self.assertRegex((ENV / "uv-bootstrap.txt").read_text(),
                         r"^uv==0\.14\.0 --hash=sha256:[0-9a-f]{64}\n?$")

    def test_lock(self):
        lock = read(ENV / "uv.lock")
        self.assertEqual(lock["requires-python"], "==3.12.16")
        packages = {p["name"]: p for p in lock["package"]}
        self.assertEqual(packages["harbor"]["version"], "0.32.0")
        self.assertTrue({"inspect-ai", "inspect-harbor"}.isdisjoint(packages))
        self.assertEqual(packages["guanxi-bench-harbor"]["dependencies"], [{"name": "harbor"}])
        for package in lock["package"]:
            with self.subTest(name=package["name"]):
                for dep in package.get("dependencies", []):
                    self.assertIn(dep["name"], packages)
                if package["name"] == "guanxi-bench-harbor":
                    continue
                self.assertEqual(package["source"], {"registry": "https://pypi.org/simple"})
                self.assertTrue(package["wheels"])
                for artifact in package["wheels"] + ([package["sdist"]] if "sdist" in package else []):
                    self.assertTrue(artifact["url"].startswith("https://files.pythonhosted.org/"))
                    self.assertIsNotNone(re.fullmatch("sha256:[0-9a-f]{64}", artifact["hash"]))


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "Linux/WSL Bash")
class HarborCheck(unittest.TestCase):
    def run_check(self, **settings):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "contact"
            scripts = {
                "uname": "echo Linux x86_64",
                "grep": "exit 0",
                "nproc": "echo 4",
                "free": "exit 0",
                "df": "exit 0",
                "docker": """
case "$1" in
  context) echo "$ENDPOINT"; exit 0 ;;
esac
echo "${DOCKER_CONTEXT:-$DOCKER_HOST}" >> "$CONTACT"
case "$1" in
  info) echo linux/amd64 ;;
  compose) echo private-diagnostic >&2; echo "$COMPOSE"; exit "$RC" ;;
  version) echo 29 ;;
esac""",
                "python3": """
while [[ "$1" != --target ]]; do shift; done
mkdir -p "$2/bin"
cp "$STUB" "$2/bin/uv"
""",
                "fake-uv": """
echo "$TMPDIR" >&2
if [[ "$1" == sync ]]; then
  mkdir -p "$UV_PROJECT_ENVIRONMENT/bin"
  cp /usr/bin/true "$UV_PROJECT_ENVIRONMENT/bin/python"
  cp "$STUB" "$UV_PROJECT_ENVIRONMENT/bin/harbor"
elif [[ "$*" == "pip freeze"* ]]; then
  echo "harbor==0.32.0"
fi""",
            }
            if not shutil.which("sha256sum", path="/usr/bin:/bin"):
                scripts["sha256sum"] = 'exec shasum -a 256 "$@"'
            for name, body in scripts.items():
                path = root / name
                path.write_text("#!/bin/bash\nset -e\n" + body + "\n")
                path.chmod(0o700)
            env = dict(PATH=f"{root}:/usr/bin:/bin", TMPDIR=tmp, CONTACT=str(marker),
                       STUB=str(root / "fake-uv"), ENDPOINT="unix:///var/run/docker.sock",
                       RC="0", COMPOSE="v2.40.3")
            result = subprocess.run(["bash", "env/harbor/check.sh"], cwd=BENCH,
                                    env=env | settings | {"CDPATH": str(BENCH)},
                                    capture_output=True, text=True, timeout=10)
            log = result.stdout + result.stderr
            self.assertNotIn("private-diagnostic", log)
            self.assertNotIn("remote.invalid", log)
            self.assertNotIn(tmp, log)
            self.assertNotIn(str(ENV), log)
            return result.returncode, log, marker.read_text() if marker.exists() else ""

    def test_missing_or_old_compose(self):
        for options in ({"RC": "1"}, {"COMPOSE": "1.29.2"}):
            with self.subTest(options=options):
                rc, log, _ = self.run_check(**options)
                self.assertNotEqual(rc, 0)
                self.assertIn("Compose", log)

    def test_remote_rejected_before_contact(self):
        for opts in ({"ENDPOINT": "ssh://remote.invalid"}, {"DOCKER_HOST": "tcp://remote.invalid:2376"},
                     {"DOCKER_CONTEXT": "named", "DOCKER_HOST": "unix:///var/run/docker.sock",
                      "ENDPOINT": "ssh://remote.invalid"},
                     {"DOCKER_CONTEXT": "named", "DOCKER_HOST": "tcp://remote.invalid:2376"}):
            with self.subTest(opts=opts):
                rc, log, contact = self.run_check(**opts)
                self.assertNotEqual(rc, 0)
                self.assertIn("local", log)
                self.assertFalse(contact)

    def test_local_socket_and_path_free_checksums(self):
        rc, log, contact = self.run_check(DOCKER_CONTEXT="named")
        self.assertEqual(rc, 0, log)
        self.assertEqual(set(contact.splitlines()), {"unix:///var/run/docker.sock"})
        self.assertRegex(log, r"[a-f0-9]{64}  uv.lock")
        self.assertRegex(log, r"[a-f0-9]{64}  packages-1")
