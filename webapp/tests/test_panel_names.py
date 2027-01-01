"""Whose certificates can have the name of a panel user."""
import asyncio

import pytest

from app.dbmodels.tinypki import AdminRole, TinyInvitation
from app.internal import admins, invitation_logic
from app.internal.exc import TinyPKIError
from app.internal.invitation_logic import Names, check_invitation_names, check_not_panel_user, check_panel_names

ADMIN, OPERATOR, ACCOUNT = Names.BY_ADMINISTRATOR, Names.BY_OPERATOR, Names.OF_THE_ACCOUNT


@pytest.fixture(autouse=True)
def panel_users(monkeypatch):
    users = {"anna@example.com", "anna", "anna.example.com"}
    monkeypatch.setattr(invitation_logic, "find_admin", lambda _session, names: next((n for n in names if n in users), None))
    monkeypatch.setattr(invitation_logic, "sign_in_provisioners", lambda _session: ["tinypki"])


@pytest.mark.parametrize("cn, sans, source, provisioner, error", [
    # it would sign in to the panel
    (None, ["email:anna@example.com"], ADMIN, "tinypki", "NAME_IS_ADMIN"),
    (None, ["email:anna@example.com"], ACCOUNT, "tinypki", "NAME_IS_ADMIN"),
    ("anna", ["email:ben@example.com"], ADMIN, "tinypki", "NAME_IS_ADMIN"),
    # it's only for services
    ("anna@example.com", ["email:Anna@example.com"], ADMIN, "collaborators", None),
    ("anna@example.com", ["email:Anna@example.com"], ACCOUNT, "collaborators", None),
    ("anna@example.com", ["email:anna@example.com"], OPERATOR, "collaborators", "PANEL_USER_PROTECTED"),
    ("Anna", ["email:ben@example.com"], OPERATOR, "collaborators", "PANEL_USER_PROTECTED"),
    # a username is its owner's choice
    ("anna", ["email:ben@example.com"], ACCOUNT, "collaborators", "NAME_IS_ADMIN"),
    (None, ["email:anna@example.com", "dns:anna.example.com"], ACCOUNT, "collaborators", "NAME_IS_ADMIN"),
    # nobody's in the panel
    ("ben", ["email:ben@example.com"], OPERATOR, "tinypki", None)])
def test_names_of_panel_users(cn, sans, source, provisioner, error):
    if not error:
        return check_panel_names(None, cn, sans, source, provisioner)

    with pytest.raises(TinyPKIError) as e:
        check_panel_names(None, cn, sans, source, provisioner)

    assert e.value.reason.name == error


@pytest.mark.parametrize("sans, refused", [
    # the certificate would sign in as the second one, because DNS names come first there
    (["email:ben@example.com", "dns:Anna"], True),
    (["dns:ben", "email:anna@example.com"], True),
    (["dns:anna", "dns:anna.example.com"], True),
    # the one that it's for
    (["dns:anna", "email:ben@example.com"], False),
    (["dns:anna", "dns:Anna"], False),
    (["email:ben@example.com", "dns:ben"], False)])
def test_an_invitation_to_the_panel_has_no_other_panel_users_name(monkeypatch, sans, refused):
    async def not_reserved(*_):
        return False

    class Session:
        commits = 0

        def commit(self):
            self.commits += 1

    monkeypatch.setattr(invitation_logic, "is_reserved", not_reserved)
    monkeypatch.setattr(invitation_logic, "lock", lambda *_: None)
    session = Session()

    def refusal(check) -> str | None:
        try:
            check()
        except TinyPKIError as e:
            return e.reason.name

    expected = "PANEL_NAME_OF_ANOTHER" if refused else None
    invitation = TinyInvitation(subject_alt_names=sans, grants_role=AdminRole.OPERATOR)
    assert refusal(lambda: asyncio.run(check_invitation_names(None, None, sans, AdminRole.OPERATOR, ADMIN, "tinypki"))) == expected
    # again when the certificate is issued, and the lock is given back
    assert refusal(lambda: check_not_panel_user(session, invitation, "tinypki")) == expected and session.commits == 1


@pytest.mark.parametrize("grants_role, name, found", [
    (None, "ben@example.com", True), (None, "ben", True),
    (AdminRole.OPERATOR, "ben@example.com", False), (AdminRole.OPERATOR, "ben", True)])
def test_names_of_certificates_that_are_being_issued(grants_role, name, found):
    class Session:
        def exec(self, _query):
            return self

        def all(self) -> list:
            return [TinyInvitation(subject_alt_names=["email:ben@example.com", "dns:ben"], grants_role=grants_role)]

    assert admins.being_issued(Session(), [name], admins.datetime.now()) is found
