"""
Someone in a browser, who gets certificates without the panel.
"""
import json
import os
import re
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from common import Certificate, Http, MOCK_HOST, MOCK_PORT, TinyPKI, check, new_csr


class Browser:
    """Keeps cookies, and signs in with the providers of mock_services.py."""
    # "code" and "state" of every answer of a provider
    answers: set[str] = set()

    def __init__(self, https: TinyPKI):
        self.https, self.cookies = https, {}  # by the site they belong to
        self.mock = Http(f"https://{MOCK_HOST}:{MOCK_PORT}", https.cafile)

    def request(self, method: str, path: str, **kw):
        cookies = self.cookies.setdefault(self.https.site(path).base, {})
        cookie = "; ".join(f"{k}={v}" for k, v in cookies.items())
        status, content, headers = self.https.request(method, path, headers={"Cookie": cookie} if cookie else {}, **kw)

        for name, value in headers.items():
            if name.lower() == "set-cookie":
                check(all(a in value for a in ("Secure", "HttpOnly", "SameSite=lax", "Path=/")), f"cookie: {value}")
                cookies[value.partition("=")[0]] = value.partition("=")[2].partition(";")[0]

        return status, content, headers

    def json(self, method: str, path: str, *, expect: int = 200, **kw):
        status, content, _ = self.request(method, path, **kw)
        check(status == expect, f"{method} {path}: expected HTTP {expect}, got {status}: {content[:300]!r}")
        return json.loads(content) if content else None

    def redeem(self, method: str, path: str, expect: int = 200, **body):
        return self.json(method, f"/public/api/redeem/{path}", expect=expect, **({"body": body} if method == "POST" else {}))

    def to_provider(self, user: dict, url: str) -> str:
        """Signs in as the user; returns the address that the provider sends the browser to."""
        check(url.startswith(self.mock.base), f"not the provider: {url}")
        self.mock.json("POST", "/control/user", body=user)
        status, _, headers = self.mock.request("GET", url.removeprefix(self.mock.base))
        check(status == 302 and headers["Location"].startswith(self.https.base), f"provider: {status} {headers}")
        answer = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)
        self.answers.update(v for name in ("code", "state") for v in answer.get(name, []))
        return headers["Location"].removeprefix(self.https.base)

    def sign_in(self, user: dict, provider: str | None = None) -> dict:
        """Returns the session afterwards."""
        query = "?" + urllib.parse.urlencode({"provider": provider}) if provider else ""
        status, _, headers = self.request("GET", f"/public/api/redeem/sign-in{query}")
        check(status == 303, f"sign-in: {status}")
        status, _, headers = self.request("GET", self.to_provider(user, headers["Location"]))
        check((status, headers["Location"]) == (303, "/access"), f"callback: {status} {headers}")
        return self.redeem("GET", "session")

    def confirm(self, step_: dict, to: str) -> None:
        """With the code that was sent."""
        self.redeem("POST", "send-code", 204, step=step_["id"])
        self.redeem("POST", "verify-code", 204, step=step_["id"], code=self.sent_code(to))

    def sent_code(self, to: str) -> str:
        texts = [m["text"] for m in self.mock.json("GET", "/control/messages") if m["to"] == to]
        check(bool(texts), f"nothing was sent to {to}")
        return re.search(r"\b\d{6}\b", texts[-1]).group()

    def collect(self, workdir: str, name: str, subject: str, san: str, **start) -> Certificate:
        init = self.redeem("POST", "start", **start)
        key, csr = new_csr(workdir, name, subject, san)
        res = self.redeem("POST", "client-side", token=init["token"], csr=open(csr).read())
        cert = os.path.join(workdir, f"{name}.pem")
        open(cert, "w").write(res["certChain"])
        return cert, key


def at_once(*requests) -> list[int]:
    """Statuses of requests, each a function, that are sent at the same moment."""
    barrier = threading.Barrier(len(requests))

    def send(request) -> int:
        barrier.wait()
        return request()[0]

    with ThreadPoolExecutor(len(requests)) as pool:
        return list(pool.map(send, requests))
