"""gateway-dmz reads the webapp's database, so both have to have the same idea of it: the version of the schema, and what may be read."""
import re
from pathlib import Path

from app.internal.gateway_role import ADDS, READS

ROOT = Path(__file__).parents[2]
STORE = (ROOT / "gateway-dmz" / "store.go").read_text()


def test_schema_is_the_newest():
    revisions, replaced = set(), set()

    for file in (ROOT / "webapp" / "alembic" / "versions").glob("*.py"):
        source = file.read_text()
        revisions.add(re.search(r"^revision: str = '(\w+)'$", source, re.MULTILINE).group(1))
        replaced |= set(re.findall(r"^down_revision: .* = '(\w+)'$", source, re.MULTILINE))

    assert revisions - replaced == {re.search(r'^const expectedSchema = "(\w+)"$', STORE, re.MULTILINE).group(1)}


def test_everything_that_may_be_read_is():
    """That the rest can't be read is tested by the end-to-end tests, with the database itself."""
    queries = STORE[STORE.index("const (\n\tquerySchema"):STORE.index("type store struct")]
    tables = set(re.findall(r"(?:FROM|JOIN|INTO) (\w+)", queries))
    assert tables == READS.keys() | ADDS.keys()

    for table, columns in {**READS, **ADDS}.items():
        assert [c for c in columns if not re.search(rf"\b{c}\b", queries)] == [], table
