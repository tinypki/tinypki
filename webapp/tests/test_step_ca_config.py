"""Settings of Step CA's provisioners have to survive being read, shown in the panel, and written back."""
import json

import pytest

from app.internal import step_ca_config as config
from app.internal.x509_template import CSR_SUBJECT, STEP_DEFAULT, STEP_SUBJECT, recognize, render


@pytest.mark.parametrize("source", [STEP_SUBJECT, CSR_SUBJECT])
@pytest.mark.parametrize("settings", [
    {}, dict(usages=["server"]), dict(usages=["client"], crl_url="https://pki.example.com/public/api/crl"),
    dict(organization='Quotes " and \\ and {{ braces }}', country="PL"), dict(organizational_unit="Zażółć")])
def test_template_is_recognized(source, settings):
    found = recognize(render(source, **settings))
    assert found is not None and found[0] == source
    assert {k: v for k, v in found[1].items() if v} == {"usages": ["server", "client"], **settings}


@pytest.mark.parametrize("template", ["", "{}", "nonsense", STEP_DEFAULT + "\n", STEP_DEFAULT.replace("digitalSignature", "keyAgreement")])
def test_template_of_somebody_else(template):
    assert recognize(template) is None


def test_simple_settings_survive():
    simple = config.SimpleX509Template(usages=["client"], organization="Example Ltd")
    stored = config.simple_template_to_step(simple, None)
    assert config.simple_template_from_step(stored) == simple
    assert config.simple_template_from_step(None) == config.SimpleX509Template()
    assert config.simple_template_from_step(config.x509_template_to_step(config.Template(template="{}"))) is None


def test_template_survives():
    template = config.Template(template="{{ toJson .Subject }}", data='{"a": 1}')
    assert config.template_from_step(config.template_to_step(template)) == template
    assert config.template_from_step(None) is None
    assert config.template_to_step(None) is None

    with pytest.raises(ValueError):
        config.Template(template="x", data="[1]")


def test_claims_survive():
    stored = config.claims_to_step(config.Claims(x509=config.Durations(default="24h", min="5m", max="48h")))
    assert config.claims_to_step(config.claims_from_step(stored)) == stored
    assert config.claims_from_step(None) is None and config.claims_to_step(None) is None


def test_policy_survives():
    policy = config.NamePolicy(x509=config.X509Policy(allow=config.X509Names(dns=["*.example.com"])))
    assert config.policy_from_step(config.policy_to_step(policy)) == policy
    assert config.policy_from_step(None) is None


@pytest.mark.parametrize("algorithm", ["EC P-256", "EC P-384", "EC P-521", "RSA 2048", "Ed25519"])
def test_public_key_is_only_that(algorithm):
    key = config.generate_key(algorithm)
    public = config.parse_public_key(key.export_private())
    assert "d" not in public and public["kid"] == key["kid"]
    # the same key as PEM; it has no id then, so it gets the one that Step CA would give it
    assert config.parse_public_key(key.export_to_pem().decode())["kid"] == key.thumbprint()


@pytest.mark.parametrize("value", ["", "{", "{}", '{"kty": "oct", "k": "c2VjcmV0"}', "-----BEGIN PUBLIC KEY-----"])
def test_public_key_refuses(value):
    with pytest.raises(ValueError):
        config.parse_public_key(value)


def test_revision_changes_with_the_settings():
    record = {"name": "a", "claims": {"disableRenewal": True}}
    assert config.settings_revision(record) == config.settings_revision(json.loads(json.dumps(record)))
    assert config.settings_revision(record) != config.settings_revision({**record, "claims": None})
