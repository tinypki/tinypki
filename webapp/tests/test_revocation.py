"""Certificates that are issued while access is being ended."""
import asyncio
from types import SimpleNamespace

import pytest
from sqlalchemy.dialects import postgresql

from app.dbmodels.index import Certificate
from app.dbmodels.tinypki import AdminRole, TinyAdmin, TinyInvitation
from app.internal import account_revocation
from app.internal.account_revocation import revoke_with_issuing
from app.internal.exc import TinyPKIError, TinyPKIErrorReason
from app.internal.people import Ended
from app.routers import api_admins, api_people
from app.stepapi.revoke import RevocationReason

REASON = RevocationReason.affiliationChanged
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


@pytest.fixture
def revoked(monkeypatch) -> list[str]:
    revoked: list[str] = []

    async def revoke_all(_session, serials, _reason):
        revoked.extend(serials)

    monkeypatch.setattr(account_revocation, "revoke_all", revoke_all)
    return revoked


def remove_from_panel(monkeypatch, session: IssuingSession) -> list[str]:
    """Lets the panel's endpoint do it. Returns who is removed."""
    removed: list[str] = []

    for name, replacement in {
        "get_removable_admin": lambda _session, identity, _now: TinyAdmin(identity=identity, role=AdminRole.ADMIN),
        "cancel_admin_invitations": lambda *_: [],
        "admin_certificates": lambda *_: [Certificate(serial_no="1")] if session.rounds < 0 else [],
        "remove_admin": lambda _session, identity, _now: removed.append(identity),
        "audit": lambda *_, **_details: None,
    }.items():
        monkeypatch.setattr(api_admins, name, replacement)

    return removed


def test_blocking_an_account_waits_for_its_certificate(monkeypatch, revoked, waited):
    session = IssuingSession(TinyInvitation(account_id=7))
    monkeypatch.setattr(account_revocation, "split_by_panel_access", lambda s, _ids: (["1"] if s.rounds < 0 else [], []))
    assert asyncio.run(account_revocation.revoke_account_certificates(session, [7])) == revoked == ["1"]
    assert len(waited) == 2
    # also one that has been issued, until it's in the index
    assert "status = 'LOCKED' OR tinyinvitation.status = 'ISSUED' AND (tinyinvitation.serial_no NOT IN (SELECT" in session.sql


def test_nobody_waits_for_others(revoked, waited):
    session = IssuingSession(TinyInvitation(id=1, account_id=7), rounds=1000)
    assert asyncio.run(revoke_with_issuing(session, lambda i: i.account_id == 8, lambda: ["1"], REASON)) == revoked == ["1"]
    assert not waited


def test_access_has_not_ended_while_a_certificate_cannot_be_found(monkeypatch, revoked, waited):
    session = IssuingSession(TinyInvitation(id=12, account_id=7, grants_role=AdminRole.ADMIN, subject_alt_names=["dns:anna"]), rounds=1000)

    with pytest.raises(TinyPKIError) as e:
        asyncio.run(revoke_with_issuing(session, lambda i: i.account_id == 7, lambda: ["1"], REASON))

    assert (e.value.status_code, e.value.reason) == (409, TinyPKIErrorReason.REVOKE_STILL_ISSUING) and "#12" in e.value.message
    # the others aren't left valid because of it
    assert revoked == ["1"] and len(waited) == 20

    removed = remove_from_panel(monkeypatch, session)
    with pytest.raises(TinyPKIError):
        asyncio.run(api_admins.route_api_remove_admin("anna", REQUEST, session))
    assert not removed


def test_removing_a_panel_user_waits_for_their_certificate(monkeypatch, revoked, waited):
    session = IssuingSession(TinyInvitation(grants_role=AdminRole.ADMIN, subject_alt_names=["email:anna@example.com", "dns:Anna"]))
    removed = remove_from_panel(monkeypatch, session)
    asyncio.run(api_admins.route_api_remove_admin("anna", REQUEST, session))
    assert (len(waited), revoked, removed) == (2, ["1"], ["anna"])


def test_access_to_the_panel_is_taken_from_one_at_a_time(monkeypatch):
    administrators, yielded = {"anna", "ben", "carl", "dora"}, asyncio.sleep

    def check(_session, identity, _now):
        if administrators == {identity}:
            raise TinyPKIError(400, TinyPKIErrorReason.LAST_ADMIN)
        return TinyAdmin(identity=identity, role=AdminRole.ADMIN)

    async def revoke(*_) -> list[str]:
        for _ in range(5):
            await yielded(0)
        return []

    async def end_access(session, name):
        check(session, name, None)
        await revoke()
        administrators.remove(name)
        return Ended([], [], [])

    def set_role(session, identity, role, _now):
        check(session, identity, None)
        administrators.remove(identity)
        return TinyAdmin(identity=identity, role=role)

    for name, replacement in {
        "get_removable_admin": check, "cancel_admin_invitations": lambda *_: [], "revoke_with_issuing": revoke,
        "remove_admin": lambda _session, identity, _now: administrators.remove(identity), "set_role": set_role,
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
