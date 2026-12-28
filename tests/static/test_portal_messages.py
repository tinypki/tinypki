"""
The portal translates messages by their English text (frontend/portal/messages.ts), so they have to stay the same where they come from.
"""
import re
from pathlib import Path

ROOT = Path(__file__).parents[2]
# after the comment with the name of a file, the messages from there
_SECTION = re.compile(r"^    // (\S+)\n((?:    (?!//).*\n)+)", re.MULTILINE)


def _joined(source: str) -> str:
    """Texts that are written in parts, as one."""
    return re.sub(r"""["`]\s*\+?\s*["`]""", "", source)


def test_messages_are_still_the_same():
    sections = _SECTION.findall((ROOT / "frontend" / "portal" / "messages.ts").read_text())
    assert len(sections) >= 5

    for name, lines in sections:
        source = _joined((ROOT / name if name.split("/")[0] in ("webapp", "portal-dmz") else ROOT / "frontend" / name).read_text())
        messages = re.findall(r'^    "(.*)",$', _joined(lines), re.MULTILINE)
        assert messages, name
        assert [m for m in messages if m not in source] == [], f"not in {name}"
