"""Certificates that are issued while access is being ended."""
import asyncio
from types import SimpleNamespace

import pytest
from sqlalchemy.dialects import postgresql

from app.dbmodels.index import Certificate
from app.dbmodels.tinypki import AdminRole, TinyAdmin, TinyInvitation
from app.internal import account_revocation
from app.internal.exc import TinyPKIError, TinyPKIErrorReason
from app.internal.people import Ended
from app.routers import api_admins, api_people


REQUEST = SimpleNamespace(state=SimpleNamespace(auth_client_cert={"identity": "ben", "role": AdminRole.ADMIN}))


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


def test_removing_a_panel_user_waits_for_their_certificate(monkeypatch, waited):
    session = IssuingSession(TinyInvitation(grants_role=AdminRole.ADMIN, subject_alt_names=["email:anna@example.com", "dns:Anna"]))
    revoked, removed = [], []

    async def revoke_all(_session, serials, _reason):
        revoked.extend(serials)

    for name, replacement in {
        "get_removable_admin": lambda _session, identity, _now: TinyAdmin(identity=identity, role=AdminRole.ADMIN),
        "cancel_admin_invitations": lambda *_: [],
        "admin_certificates": lambda s, *_: [Certificate(serial_no="1")] if s.rounds < 0 else [],
        "revoke_all": revoke_all,
        "remove_admin": lambda _session, identity, _now: removed.append(identity),
        "audit": lambda *_, **_details: None,
    }.items():
        monkeypatch.setattr(api_admins, name, replacement)

    asyncio.run(api_admins.route_api_remove_admin("anna", REQUEST, session))
    assert (len(waited), revoked, removed) == (2, ["1"], ["anna"])


def test_access_to_the_panel_is_taken_from_one_at_a_time(monkeypatch):
    administrators, yielded = {"anna", "ben", "carl", "dora"}, asyncio.sleep

    def check(_session, identity, _now):
        if administrators == {identity}:
            raise TinyPKIError(400, TinyPKIErrorReason.LAST_ADMIN)
        return TinyAdmin(identity=identity, role=AdminRole.ADMIN)

    async def revoke_all(*_):
        for _ in range(5):
            await yielded(0)

    async def end_access(session, name):
        check(session, name, None)
        await revoke_all()
        administrators.remove(name)
        return Ended([], [], [])

    def set_role(session, identity, role, _now):
        check(session, identity, None)
        administrators.remove(identity)
        return TinyAdmin(identity=identity, role=role)

    for name, replacement in {
        "get_removable_admin": check, "cancel_admin_invitations": lambda *_: [], "admin_certificates": lambda *_: [],
        "revoke_all": revoke_all, "remove_admin": lambda _session, identity, _now: administrators.remove(identity), "set_role": set_role,
        "audit": lambda *_, **_details: None,
    }.items():
        monkeypatch.setattr(api_admins, name, replacement)

    monkeypatch.setattr(api_people, "end_access", end_access)
    monkeypatch.setattr(api_people, "audit", lambda *_, **_details: None)

    async def all_at_once():
        return await asyncio.gather(
            api_admins.route_api_remove_admin("anna", REQUEST, IssuingSession()),
            api_people.route_api_end_access("ben", REQUEST, IssuingSession()),
            api_admins.route_api_set_role("carl", api_admins.RoleRequest(role=AdminRole.OPERATOR), REQUEST, IssuingSession()),
            api_admins.route_api_remove_admin("dora", REQUEST, IssuingSession()), return_exceptions=True)

    errors = [e for e in asyncio.run(all_at_once()) if e]
    assert [e.reason for e in errors] == [TinyPKIErrorReason.LAST_ADMIN] and len(administrators) == 1
