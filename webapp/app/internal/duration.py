import re
import secrets
from decimal import Decimal

# Go's units, and days and years, which Step CA doesn't know
_HOURS = {"y": 365 * 24, "d": 24}
_UNITS = {
    "y":  365 * 24 * 3600,
    "d":  24 * 3600,
    "h":  3600,
    "m":  60,
    "s":  1,
    "ms": 1e-3,
    "us": 1e-6,
    "µs": 1e-6,
    "ns": 1e-9,
}
_PART = r'(\d+\.?\d*|\.\d+)(ns|µs|us|ms|[ydhms])'
_DURATION = re.compile(rf'([+-]?)((?:{_PART})+)')


def parse_duration(s: str) -> float:
    """
    Parse a duration into seconds (float): a Go time.ParseDuration string (h, m, s, ms, us (µs), ns, and one sign in
    front of the whole duration), or one that also uses days (d, 24 hours) and years (y, 365 days).
    Examples: "24h", "2h45m", "300ms", "1.5h", "-1h30m" (-5400.0), "90d", "1y"
    """
    if s in ("0", "+0", "-0"):
        return 0.0

    match = _DURATION.fullmatch(s)

    if not match:
        raise ValueError(f"Invalid duration string: {s!r}")

    total = sum(float(value) * _UNITS[unit] for value, unit in re.findall(_PART, match[2]))
    return -total if match[1] == "-" else total


def to_go_duration(s: str) -> str:
    """The same duration for Step CA, with days and years as hours: "90d" -> "2160h". Others stay as they are."""
    def convert(match: re.Match) -> str:
        if match[2] not in _HOURS:
            return match[0]

        hours = Decimal(match[1]) * _HOURS[match[2]]
        return f"{hours.normalize():f}h"

    return re.sub(_PART, convert, s)


# certificates for less than a month are renewed all the time anyway
SPREAD_FROM = "30d"
SPREAD_PART = 0.1


def is_spread(validity: str) -> bool:
    return parse_duration(validity) >= parse_duration(SPREAD_FROM)


def spread_validity(validity: str, shortest: str) -> str:
    """
    A random duration, in whole minutes, that is up to a tenth shorter than the given one of at least SPREAD_FROM, but not
    shorter than `shortest`. Certificates of people who got them on the same day then don't all expire on the same day.
    """
    seconds = parse_duration(validity)
    longest_minutes = int(seconds // 60)
    least_minutes = -int(-max(seconds * (1 - SPREAD_PART), parse_duration(shortest)) // 60)
    return f"{longest_minutes - secrets.randbelow(max(longest_minutes - least_minutes, 0) + 1)}m"


def shorter_duration(a: str, b: str) -> str:
    return min(a, b, key=parse_duration)
