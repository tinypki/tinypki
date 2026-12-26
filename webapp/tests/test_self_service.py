import pytest

from app.internal.exc import TinyPKIError
from app.internal.identity import Profile
from app.internal.self_service import Condition, SelfService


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
