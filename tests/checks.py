#!/usr/bin/env python3
"""
Everything that can be checked without starting TinyPKI, in Docker: the linter, the type checker and the unit tests of the webapp,
the tests of portal-dmz, gateway-dmz and the programs that start the reverse proxies, the compose files and the shell scripts. The
frontend is checked when its image is built.

    python3 tests/checks.py             # all of them, at the same time
    python3 tests/checks.py pytest      # only one; what follows is passed on, e.g. -k redeem
"""
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "tinypki-checks"
GO = "golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa"
SHELLCHECK = "koalaman/shellcheck:v0.11.0@sha256:61862eba1fcf09a484ebcc6feea46f1782532571a34ed51fedf90dd25f925a8d"


def in_docker(image: str, *command: str, options: tuple[str, ...] = (), network: str = "none") -> list[str]:
    # hardly anything here needs the network, and nothing may change the repository
    return ["docker", "run", "--rm", "--network", network, "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
            "-v", f"{ROOT}:/repo:ro", *options, image, *command]


def checks() -> dict[str, list[str]]:
    go = ("sh", "-c", 'test -z "$(gofmt -l . | tee /dev/stderr)" && go mod verify && go vet ./... && go test ./...')

    return {
        "ruff": in_docker(IMAGE, "ruff", "check", ".", "../tests"),
        "mypy": in_docker(IMAGE, "mypy", "app"),
        "pytest": in_docker(IMAGE, "pytest", "tests", "../tests/static"),
        **{name: in_docker(GO, *go, options=("-w", f"/repo/{name}")) for name in ("portal-dmz", "caddy")},
        # the only one with a dependency, which is downloaded; go.sum says which one it has to be
        "gateway-dmz": in_docker(GO, *go, options=("-w", "/repo/gateway-dmz", "-e", "GOPATH=/tmp/go"), network="bridge"),
        "shellcheck": in_docker(SHELLCHECK, "--severity=warning", "webapp/entrypoint.sh", "images/tinypki-ca/init.sh",
                                "images/tinypki-ca/migrate-badger.sh", "postgres/backup.sh", "postgres/restore.sh",
                                options=("-w", "/repo")),
    }


def main() -> int:
    only, *arguments = sys.argv[1:] or [None]
    subprocess.run(["docker", "build", "-q", "--target", "checks", "-t", IMAGE, str(ROOT / "webapp")], check=True,
                   stdout=subprocess.DEVNULL)

    commands = checks()

    if only is not None:
        if only not in commands:
            sys.exit(f"No such check: {only}. There are: {', '.join(commands)}")

        return subprocess.run([*commands[only], *arguments]).returncode

    def run(command: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    with ThreadPoolExecutor() as pool:
        results = dict(zip(commands, pool.map(run, commands.values()), strict=True))

    for name, result in results.items():
        print(f"=== {name}: {'ok' if result.returncode == 0 else 'FAILED'}\n{result.stdout.strip()}\n")

    return int(any(r.returncode for r in results.values()))


if __name__ == "__main__":
    sys.exit(main())
