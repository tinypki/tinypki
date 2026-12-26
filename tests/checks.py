#!/usr/bin/env python3
"""
Everything that can be checked without starting TinyPKI, in Docker: the linter, the type checker and the unit tests of the webapp,
the tests of the DMZ, and the compose files with the scripts in them. The frontend is checked when its image is built.

    python3 tests/checks.py             # all of them, at the same time
    python3 tests/checks.py pytest      # only one; what follows is passed on, e.g. -k redeem
"""
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "tinypki-checks"
GO = "golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa"
SHELLCHECK = "koalaman/shellcheck:v0.11.0@sha256:61862eba1fcf09a484ebcc6feea46f1782532571a34ed51fedf90dd25f925a8d"


def in_docker(image: str, *command: str, options: tuple[str, ...] = ()) -> list[str]:
    # nothing here needs the network, or may change the repository
    return ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
            "-v", f"{ROOT}:/repo:ro", *options, image, *command]


def checks(scripts: str) -> dict[str, list[str]]:
    embedded = ("-v", f"{scripts}:/scripts")
    return {
        "ruff": in_docker(IMAGE, "ruff", "check", ".", "../tests"),
        "mypy": in_docker(IMAGE, "mypy", "app"),
        "pytest": in_docker(IMAGE, "pytest", "tests", "../tests/static"),
        "dmz": in_docker(GO, "sh", "-c", 'test -z "$(gofmt -l . | tee /dev/stderr)" && go vet ./... && go test ./...',
                         options=("-w", "/repo/dmz")),
        "shellcheck": in_docker(SHELLCHECK, "--severity=warning",
                                # quotes in a variable: it's for Caddy, not for the shell
                                "--exclude=SC2089,SC2090", "webapp/entrypoint.sh", "images/tinypki-ca/init.sh",
                                "images/tinypki-ca/migrate-badger.sh", *(f"/scripts/{name}" for name in sorted(os.listdir(scripts))),
                                options=("-w", "/repo", *embedded)),
    }


def main() -> int:
    only, *arguments = sys.argv[1:] or [None]
    subprocess.run(["docker", "build", "-q", "--target", "checks", "-t", IMAGE, str(ROOT / "webapp")], check=True,
                   stdout=subprocess.DEVNULL)

    with tempfile.TemporaryDirectory() as scripts, ThreadPoolExecutor() as pool:
        subprocess.run(in_docker(IMAGE, "python3", "../tests/static/embedded_scripts.py", "/scripts",
                                 options=("-v", f"{scripts}:/scripts")), check=True)
        commands = checks(scripts)

        if only is not None:
            if only not in commands:
                sys.exit(f"No such check: {only}. There are: {', '.join(commands)}")

            return subprocess.run([*commands[only], *arguments]).returncode

        def run(command: list[str]) -> subprocess.CompletedProcess:
            return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        results = dict(zip(commands, pool.map(run, commands.values()), strict=True))

    for name, result in results.items():
        print(f"=== {name}: {'ok' if result.returncode == 0 else 'FAILED'}\n{result.stdout.strip()}\n")

    return int(any(r.returncode for r in results.values()))


if __name__ == "__main__":
    sys.exit(main())
