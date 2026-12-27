"""Writes the shell scripts in the compose files to the given directory, for shellcheck: embedded_scripts.py <directory>"""
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[2]
# the others include it, and are checked with it in its place
INCLUDED = "start-functions"
# not for a shell
OTHERS = {"db-init", "caddy-admin-caddyfile", "caddy-http-caddyfile", "caddy-portal-caddyfile", "gateway-caddyfile"}


def main(directory: Path) -> None:
    for compose in ("compose.yml", "compose.attach.yml"):
        # Compose would replace a single $ itself
        contents = {name: config["content"].replace("$$", "$")
                    for name, config in yaml.safe_load((ROOT / compose).read_text())["configs"].items()}
        included = contents.pop(INCLUDED)

        for name in contents.keys() - OTHERS:
            script = contents[name].replace(f". /usr/local/lib/tinypki/{INCLUDED}\n", included)
            (directory / f"{Path(compose).stem}.{name}.sh").write_text(f"# shellcheck shell=sh\n{script}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
