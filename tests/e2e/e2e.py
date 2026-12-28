#!/usr/bin/env python3
"""
End-to-end test of the TinyPKI bundle and attach mode, against real containers.

    python3 tests/e2e/e2e.py                 # build the images from this repository
    python3 tests/e2e/e2e.py --no-build      # use the images that exist already (TINYPKI_VERSION, default: 5)
    python3 tests/e2e/e2e.py --keep          # leave the containers running on failure, for debugging

Needs Docker with Compose (volume subpath support) and the `openssl` command. Uses its own compose projects,
ports and networks, and removes everything it created when it's done.

The scenarios, each of which has a file of its own with what it tests:

    bundle     compose.yml with the default settings
    attach     compose.attach.yml, with a Step CA and a database that exist already
    access     compose.yml with identity providers, one-time codes, operators and services
    wildcard   compose.yml with wildcard certificates from a public CA (dns-01)
    rotation   compose.yml, whose CA is replaced as in docs/setup-guide.md
"""
import argparse
import shutil
import sys
import tempfile
import traceback

from access import Access
from attach import Attach
from bundle import Bundle
from common import Scenario, log, run
from rotation import Rotation
from wildcard import Wildcard

SCENARIOS: dict[str, type[Scenario]] = {"bundle": Bundle, "attach": Attach, "access": Access, "wildcard": Wildcard,
                                        "rotation": Rotation}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-build", dest="build", action="store_false", help="Use existing images")
    parser.add_argument("--keep", action="store_true", help="Keep the containers on failure")
    parser.add_argument("--only", choices=list(SCENARIOS), help="Run one scenario")
    args = parser.parse_args()

    for tool in ("docker", "openssl"):
        if not shutil.which(tool):
            log(f"{tool} is required")
            return 2

    workdir = tempfile.mkdtemp(prefix="tinypki-e2e-")
    failed = False

    try:
        if args.build:
            # all of them at once, also of services that only some scenarios have. Later builds would recreate running containers
            log("--- building the images")
            run(["docker", "compose", "-f", "compose.yml", "-f", "compose.build.yml", "--profile", "*", "build"], timeout=1800)

        for name, scenario in SCENARIOS.items():
            if args.only in (None, name):
                scenario(args, workdir).run()
    except Exception:
        failed = True
        traceback.print_exc()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    log("FAILED" if failed else "All end-to-end tests passed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
