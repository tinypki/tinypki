import hashlib
import re

import pytest

from app.dbmodels.tinypki import IdentityProvider, ProviderKind
from app.internal.enrollment import Step
from app.internal.exc import TinyPKIError
from app.internal.identity import IdentityError, Profile, map_profile
from app.internal.self_service import Condition, SelfService, _is_taken


def profile(**fields) -> Profile:
    return Profile(**{"issuer": "https://github.com", "id": "1", "username": "janusz", "name": "Janusz", "email": "janusz@example.com",
                      "email_verified": True, "groups": ["staff"], "custom": {"team": ["blue"]}, **fields})


def settings(*sans: str, **fields) -> SelfService:
    return SelfService(provider="GitHub", subject_alt_names=list(sans or ["email:{email}"]), **fields)


@pytest.mark.parametrize("condition, met", [
    (dict(attribute="groups", values=["staff", "board"]), True), (dict(attribute="groups", values=["Staff"]), False),
    (dict(attribute="team", values=["blue"]), True), (dict(attribute="nothing", values=["x"]), False),
    (dict(attribute="email", values=["JANUSZ@example.com"]), True),
    (dict(attribute="email", operator="EMAIL_DOMAIN", values=["@Example.com"]), True),
    (dict(attribute="email", operator="EMAIL_DOMAIN", values=["ample.com"]), False)])
def test_conditions(condition, met):
    assert Condition(**condition).matches(profile()) is met


def test_all_conditions_have_to_be_met():
    conditions = [Condition(attribute="groups", values=["staff"]), Condition(attribute="username", values=["grazyna"])]
    assert not settings(conditions=conditions).is_eligible(profile())
    assert settings(conditions=conditions[:1]).is_eligible(profile())
    assert settings().is_eligible(profile())


@pytest.mark.parametrize("san", ["dns:fixed.example.com", "email:{username}@example.com", "ip:{id}",
                                 "dns:{password}", "dns:{username", "{email}"])
def test_names_that_cannot_be_set(san):
    with pytest.raises(ValueError):
        settings(san)


def test_names():
    chosen = settings("email:{email}", "dns:{username}.users.example.com", common_name="{name}")
    assert chosen.names(profile()) == ("Janusz", ["email:janusz@example.com", "dns:janusz.users.example.com"])
    # with a dot only where the end is fixed
    # only to be shown: without one of its own, the certificate would be an empty line in the browser's list
    assert settings().names(profile()) == ("janusz@example.com", ["email:janusz@example.com"])
    assert settings().names(profile(email="a" * 60 + "@example.com"))[0] is None
    assert chosen.names(profile(username="a.b"))[1][1] == "dns:a.b.users.example.com"


@pytest.mark.parametrize("sans, fields", [
    (["dns:{username}"], dict(username="www.example.com")), (["dns:{username}.com"], dict(username="www.example")),
    (["dns:{username}.users.example.com"], dict(username="*")), (["dns:{username}.users.example.com"], dict(username="a b")),
    (["dns:{username}.users.example.com"], dict(username=None)), (["dns:{username}.users.example.com"], dict(username="a" * 64))])
def test_accounts_that_get_no_name(sans, fields):
    with pytest.raises(TinyPKIError):
        settings(*sans).names(profile(**fields))


def test_settings_from_before_names_were_required():
    with pytest.raises(TinyPKIError):
        SelfService(provider="GitHub", common_name="{username}").names(profile())


@pytest.mark.parametrize("names, owner, taken", [
    # from an invitation that nobody signed in for
    ({"a@example.com"}, None, False), ({"a.example.com"}, None, True), ({"a@example.com", "a.example.com"}, None, True),
    # one's own, and another account's, whatever has been confirmed
    ({"a@example.com", "a.example.com"}, 1, False), ({"a@example.com"}, 2, True), ({"a.example.com"}, 2, True),
    (set(), None, False), (set(), 2, False)])
def test_names_of_others(names, owner, taken):
    assert _is_taken(names, owner, 1, {"a@example.com"}) is taken
    # an account that signs in for the first time
    assert _is_taken(names, owner, None, {"a@example.com"}) is (taken or (owner == 1 and bool(names)))


def provider_profile(**data) -> Profile:
    mapping = {name: name for name in ("id", "username", "name", "email", "groups", "team")}
    provider = IdentityProvider(name="GitHub", kind=ProviderKind.OAUTH2, client_id="x", client_secret_jwe="x", scopes="",
                                authorization_url="https://github.com/login/oauth/authorize", mapping=mapping)
    return map_profile(provider, {"id": 1, **data})


@pytest.mark.parametrize("value", ["staff ", " staff", "staff\u00a0", "\u2003staff", "staff\n", "\tstaff", "sta\u200bff"])
def test_values_that_only_look_like_another_one(value):
    found = provider_profile(username=value, groups=["other", value], team=value, email=f"{value}@example.com")
    assert (found.username, found.groups, found.custom["team"], found.email) == (None, ["other"], [], None)
    assert not Condition(attribute="groups", values=["staff"]).matches(found)
    assert not Condition(attribute="team", values=["staff"]).matches(found)

    with pytest.raises(IdentityError):
        provider_profile(id=value)


def test_values_from_a_provider():
    found = provider_profile(username="ann", name=" Ann\u200b Lee ", groups=["The staff", 9919], email="Ann@example.com")
    assert (found.id, found.username, found.name, found.email) == ("1", "ann", "Ann Lee", "ann@example.com")
    # numeric ids, e.g. of organizations on GitHub
    assert Condition(attribute="groups", values=["9919"]).matches(found)


def test_ids_of_steps_tell_nothing():
    first, second = (Step(enrollment, destination="phone:+48123456789") for enrollment in ("a", "b"))
    assert first.id == Step("a", destination="phone:+48123456789").id
    assert len({first.id, second.id, hashlib.sha256(b"phone:+48123456789").hexdigest()[:16]}) == 3
    # what the DMZ lets through
    assert re.fullmatch("[0-9a-f]{16}", first.id)
