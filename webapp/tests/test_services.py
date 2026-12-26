from types import SimpleNamespace

import pytest

from app.internal.admins import cert_identities, primary_name
from app.internal.gateway import Decision, Facts, Rule, decide, matches_identity, meets
from .certificates import make_certificate

FACTS = Facts(serial_no="1", common_name="boss@example.com", identities=("janusz@example.com", "laptop.example.com"),
              email="janusz@example.com", organizations=("Example",), organizational_units=("IT", "Ops"), provisioner="tinypki",
              blueprint="employees", identity_provider=None)


@pytest.mark.parametrize("rule, met", [
    (dict(identities=["janusz@example.com"]), True),
    (dict(identities=["*@example.com"]), True),
    (dict(identities=["*@xample.com"]), False),
    # the CN gives access to nothing
    (dict(identities=["boss@example.com"]), False),
    (dict(blueprints=["employees", "other"]), True),
    (dict(blueprints=["other"]), False),
    (dict(identity_providers=["GitHub"]), False),
    (dict(organizational_units=["Ops"]), True),
    # everything that is given has to match
    (dict(blueprints=["employees"], organizations=["Example"]), True),
    (dict(blueprints=["employees"], organizations=["Other"]), False)])
def test_rules(rule, met):
    assert meets(Rule(**rule), FACTS) is met


@pytest.mark.parametrize("rule", [{}, dict(blueprints=[]), dict(blueprints=[" "]), dict(nonsense=["x"])])
def test_rule_without_a_condition(rule):
    with pytest.raises(ValueError):
        Rule(**rule)


@pytest.mark.parametrize("identity, matches", [
    ("a@example.com", True), ("@example.com", False), ("a@b@example.com", False), ("a@sub.example.com", False), ("example.com", False)])
def test_addresses_of_a_domain(identity, matches):
    assert matches_identity("*@example.com", [identity]) is matches


def service(**fields) -> SimpleNamespace:
    return SimpleNamespace(**{"collaborators": [], "groups": [], "provisioners": None, **fields})


GROUPS = {"staff": [Rule(blueprints=["employees"])], "others": [Rule(blueprints=["other"])]}


@pytest.mark.parametrize("fields, decision", [
    ({}, Decision(trusted=True)),
    (dict(collaborators=["janusz@example.com"]), Decision(True, ("janusz@example.com",))),
    (dict(groups=["staff", "others", "deleted"]), Decision(True, (), ("staff",))),
    (dict(groups=["staff"], provisioners=["acme"]), Decision(trusted=False)),
    (dict(groups=["staff"], provisioners=["tinypki"]), Decision(True, (), ("staff",)))])
def test_decisions(fields, decision):
    assert decide(service(**fields), GROUPS, ["tinypki"], FACTS) == decision


def test_who_is_allowed():
    assert not Decision(trusted=True).allowed
    assert not Decision(trusted=False, collaborators=("a",)).allowed
    assert Decision(trusted=True, groups=("staff",)).allowed


def test_provisioner_that_nobody_trusts():
    assert decide(service(groups=["staff"]), GROUPS, [], FACTS) == Decision(trusted=False)


def test_identities_of_a_certificate():
    cert = make_certificate("admin@example.com", ("dns:Host.example.com", "email:Janusz@example.com", "ip:10.0.0.1"))
    assert cert_identities(cert) == ["host.example.com", "janusz@example.com"]
    assert primary_name(cert_identities(cert), "1") == "janusz@example.com"
    assert primary_name([], "1") == "1"
