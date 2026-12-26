"""
compose.yml and compose.attach.yml are complete files, so that an installation needs only one of them and it can be read from top to
bottom. Most of their contents is the same, though, and whatever is changed in one has to be changed in the other: this
compares them. A difference that is meant to be there belongs in the lists below.
"""
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[2]
BUNDLE, ATTACH = (yaml.safe_load((ROOT / name).read_text()) for name in ("compose.yml", "compose.attach.yml"))

# only the bundle has a CA and a database of its own
ONLY_IN_BUNDLE = {
    "services": {"acme", "backup", "ca", "db", "restore"},
    "configs": {"backup-script", "db-init", "restore-script"},
    "networks": {"acme", "database"},
    "volumes": {"acme-files", "pgdata", "step"},
}

# of the settings that TinyPKI's containers share: where the CA and the databases are
_ADDRESSES = {"STEPCA_URL", "STEPCA_FINGERPRINT", "STEPCA_DATABASE_URL", "STEPCA_DATABASE_URL_PASSWORD_FILE", "TINYPKI_DATABASE_URL",
              "TINYPKI_DATABASE_URL_PASSWORD_FILE"}

DIFFERENT = {
    # started differently, from the ground up
    "services.bootstrap",
    "services.secrets.command", "services.secrets.volumes",
    "services.webapp.depends_on", "services.webapp.networks", "services.webapp.volumes",
    "services.webapp.environment.TINYPKI_ACME_DIR", "services.webapp.environment.TINYPKI_ACME_URL",
    "services.caddy-admin.depends_on",
    "configs.caddy-admin-caddyfile.content",
    *(f"{where}.{name}" for where in ("x-tinypki-env", "services.webapp.environment") for name in _ADDRESSES),
}


def _normalize(value):
    if isinstance(value, dict):
        return {k: _normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize(v) for v in value]
    if isinstance(value, str):
        # optional in the bundle, required in the attach mode
        return re.sub(r"\$\{TINYPKI_HOSTNAME:[-?][^}]*}", "${TINYPKI_HOSTNAME}", value)

    return value


def _differences(a, b, path: str = "") -> set[str]:
    if path in DIFFERENT:
        return {path} if a != b else set()
    if isinstance(a, dict) and isinstance(b, dict):
        return {d for key in a.keys() | b.keys() for d in _differences(a.get(key), b.get(key), f"{path}.{key}".lstrip("."))}

    return {path} if a != b else set()


@pytest.mark.parametrize("section", ONLY_IN_BUNDLE)
def test_what_only_the_bundle_has(section):
    assert BUNDLE[section].keys() - ATTACH[section].keys() == ONLY_IN_BUNDLE[section]
    assert ATTACH[section].keys() <= BUNDLE[section].keys()


def test_the_rest_is_the_same():
    bundle = {key: {k: v for k, v in value.items() if k not in ONLY_IN_BUNDLE.get(key, ())} if isinstance(value, dict) else value
              for key, value in BUNDLE.items()}
    # neither one that isn't in the list, nor one in the list that doesn't exist any more
    assert _differences(_normalize(bundle), _normalize(ATTACH)) == DIFFERENT


@pytest.mark.parametrize("path, only_in_bundle", [
    ("services.webapp.networks", ["database"]),
    ("services.webapp.volumes", ["acme-files:/run/tinypki/acme"]),
    ("services.secrets.volumes", ["acme-files:/run/tinypki/acme"])])
def test_different_lists_differ_only_in_this(path, only_in_bundle):
    _, service, key = path.split(".")
    bundle, attach = BUNDLE["services"][service][key], ATTACH["services"][service][key]
    assert [item for item in bundle if item not in only_in_bundle] == attach


def test_panel_without_acme_is_the_same():
    bundle, attach = (config["configs"]["caddy-admin-caddyfile"]["content"] for config in (BUNDLE, ATTACH))
    without_acme, found = re.subn(r"(\t#[^\n]*\n)+\thandle /acme/\* \{\n.*?\n\t}\n", "", bundle, count=1, flags=re.DOTALL)
    assert found and without_acme == attach


@pytest.mark.parametrize("build, base", [("compose.build.yml", BUNDLE), ("compose.attach.build.yml", ATTACH)])
def test_services_that_are_built_exist(build, base):
    assert yaml.safe_load((ROOT / build).read_text())["services"].keys() <= base["services"].keys()
