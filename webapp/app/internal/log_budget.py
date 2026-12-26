"""
Keeps strangers from filling the log. It has a limited size, so whoever makes it grow quickly also makes it forget what happened
before. Only so many requests that anybody can send are logged in a minute, whatever becomes of them; the others are counted, and
one line a minute says how many there were. Errors are always logged. What has to be remembered for longer is in the
database (audit.py).
"""
import time
from collections import Counter

from starlette.requests import Request

from .access import GATEWAY_PATH, ME_PATH
from .proxy import Proxy, client_address, sends_certificate, sending_proxy
from .rate_limit import RateLimit, client_bucket

HEALTH_PATH = "/public/healthz"

# requests a minute that are logged: from one address, and altogether
PER_ADDRESS, ALTOGETHER = 60, 600
SUMMARY_SECONDS = 60
# addresses that are counted apart between two summaries
MAX_ADDRESSES = 1000


def is_open_to_anybody(request: Request) -> bool:
    path = request.scope["path"]
    return (path.startswith("/public/") or path in (ME_PATH, GATEWAY_PATH) or sending_proxy(request) is not Proxy.PANEL
            or not sends_certificate(request))


class LogBudget:
    """Only used in the event loop, so it needs no lock."""

    def __init__(self, per_address: int = PER_ADDRESS, altogether: int = ALTOGETHER):
        self.per_address, self.altogether = RateLimit(per_address), RateLimit(altogether)
        self.statuses: Counter[int] = Counter()
        self.addresses: Counter[str] = Counter()
        self.reported_at = time.monotonic()

    def allows(self, request: Request) -> bool:
        if request.scope["path"] == HEALTH_PATH:
            # Every few seconds, and nobody needs to know. What it's about is logged by the indexer
            return False

        return not is_open_to_anybody(request) or (
            self.per_address.allow(client_address(request)) and self.altogether.allow("all"))

    def count(self, request: Request, status: int) -> None:
        """A request that wasn't logged."""
        if request.scope["path"] == HEALTH_PATH:
            return

        self.statuses[status] += 1
        bucket = client_bucket(client_address(request))

        if bucket in self.addresses or len(self.addresses) < MAX_ADDRESSES:
            self.addresses[bucket] += 1

    def summary(self) -> dict | None:
        """What to log about the requests that weren't, once a minute. The health check asks often enough."""
        now = time.monotonic()

        if not self.statuses or now - self.reported_at < SUMMARY_SECONDS:
            return None

        out = {"requests": self.statuses.total(), "statuses": {str(k): v for k, v in sorted(self.statuses.items())},
               "most_from": dict(self.addresses.most_common(5))}
        self.statuses.clear()
        self.addresses.clear()
        self.reported_at = now
        return out


log_budget = LogBudget()
