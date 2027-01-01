"""Whose certificates can have the name of a panel user."""
import pytest

from app.internal import invitation_logic
from app.internal.exc import TinyPKIError
from app.internal.invitation_logic import Names, check_panel_names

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
