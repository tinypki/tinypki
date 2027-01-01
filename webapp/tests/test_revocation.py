"""Certificates that are issued while access is being ended."""
import asyncio

import pytest
from sqlalchemy.dialects import postgresql

from app.dbmodels.tinypki import TinyInvitation
from app.internal import account_revocation


class IssuingSession:
    """Of a database in which the invitations' certificates are being issued for a while: as often as they are asked for."""
    def __init__(self, *invitations: TinyInvitation, rounds: int = 2):
        self.invitations, self.rounds, self.sql = invitations, rounds, ""

    def exec(self, query):
        self.sql = str(query.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
        self.rounds -= 1
        return self

    def all(self) -> list:
        return list(self.invitations) if self.rounds >= 0 else []

    def rollback(self) -> None:
        pass


@pytest.fixture(autouse=True)
def waited(monkeypatch) -> list[float]:
    waited: list[float] = []

    async def sleep(seconds: float) -> None:
        waited.append(seconds)

    monkeypatch.setattr(account_revocation.asyncio, "sleep", sleep)
    return waited


def test_blocking_an_account_waits_for_its_certificate(monkeypatch, waited):
    session = IssuingSession(TinyInvitation(account_id=7))
    monkeypatch.setattr(account_revocation, "split_by_panel_access", lambda s, _ids: (["1"] if s.rounds < 0 else [], []))
    revoked = []

    async def revoke_all(_session, serials, _reason):
        revoked.extend(serials)

    monkeypatch.setattr(account_revocation, "revoke_all", revoke_all)
    assert asyncio.run(account_revocation.revoke_account_certificates(session, [7])) == revoked == ["1"]
    assert len(waited) == 2
    # also one that has been issued, until it's in the index
    assert "status = 'LOCKED' OR tinyinvitation.status = 'ISSUED' AND (tinyinvitation.serial_no NOT IN (SELECT" in session.sql


def test_nobody_waits_for_others_or_for_ever(waited):
    session = IssuingSession(TinyInvitation(account_id=7), rounds=1000)
    asyncio.run(account_revocation.wait_until_issued(session, lambda i: i.account_id == 8))
    assert not waited
    asyncio.run(account_revocation.wait_until_issued(session, lambda i: i.account_id == 7))
    assert len(waited) == 20
