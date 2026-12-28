"""
Who can use a service is decided by gateway-dmz, in Go, and shown in the panel by the webapp, in Python (internal/gateway.py). Both
have to agree. gateway-dmz/testdata/decisions.json has certificates, settings and what should become of them; this checks Python
with it, and gateway-dmz/decide_test.go checks Go.

After changing the rules, write it anew, look at what is different, and run the tests of both:

    docker run --rm -v "$PWD:/repo" -w /repo/webapp -u "$(id -u):$(id -g)" tinypki-checks \\
        sh -c 'python3 -m tests.test_gateway_decisions > /tmp/new.json && mv /tmp/new.json ../gateway-dmz/testdata/decisions.json'
"""
import json
import random
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from . import conftest  # noqa: F401  # the settings, also when it's started by itself
from app.internal.admins import allows_client_auth
from app.internal.gateway import Facts, Rule, decide, facts_of, matches_identity, meets
from .certificates import make_certificate, pem

FILE = Path(__file__).parents[2] / "gateway-dmz" / "testdata" / "decisions.json"
CN, O, OU = NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME, NameOID.ORGANIZATIONAL_UNIT_NAME  # noqa: E741


# --- what Python says ---

def facts_from(entry: dict) -> Facts:
    return facts_of(x509.load_pem_x509_certificate(entry["pem"].encode("ascii")), provisioner=entry["provisioner"],
                    blueprint=entry["blueprint"], identity_provider=entry["identity_provider"])


def describe(entry: dict) -> dict:
    facts = facts_from(entry)
    return {
        "serial_no": facts.serial_no, "name": facts.name, "common_name": facts.common_name or "", "email": facts.email or "",
        "identities": list(facts.identities), "organizations": list(facts.organizations),
        "organizational_units": list(facts.organizational_units),
        "allows_client_auth": allows_client_auth(x509.load_pem_x509_certificate(entry["pem"].encode("ascii"))),
        # the names end up in headers
        "printable": all(v.isprintable() for v in (facts.common_name or "", *facts.identities)),
    }


def decision(case: dict, certificates: dict) -> dict:
    groups = {name: [Rule.model_validate(r) for r in rules] for name, rules in case["groups"].items()}
    d = decide(SimpleNamespace(**case["service"]), groups, case["sign_in_provisioners"], facts_from(certificates[case["certificate"]]))
    return {"allowed": d.allowed, "trusted": d.trusted, "collaborators": list(d.collaborators), "groups": list(d.groups)}


# --- the tests ---

EXAMPLES = json.loads(FILE.read_text()) if FILE.exists() else {"certificates": {}, "patterns": [], "cases": []}


@pytest.mark.parametrize("name", EXAMPLES["certificates"])
def test_certificates(name):
    entry = EXAMPLES["certificates"][name]
    assert describe(entry) == entry["expected"]


def test_patterns():
    for example in EXAMPLES["patterns"]:
        assert matches_identity(example["pattern"], [example["identity"]]) is example["matches"], example


def test_decisions():
    for case in EXAMPLES["cases"]:
        assert decision(case, EXAMPLES["certificates"]) == case["expected"], case


def test_examples_are_worth_something():
    """Neither side could get them right by always saying the same, or by leaving out one of the conditions."""
    expected = [c["expected"] for c in EXAMPLES["cases"]]
    assert len(expected) >= 500
    assert sum(e["allowed"] for e in expected) >= 100 and sum(not e["allowed"] for e in expected) >= 100
    assert sum(e["trusted"] and not e["allowed"] for e in expected) >= 50
    assert any(e["collaborators"] and e["groups"] for e in expected)

    for condition in Rule.model_fields:
        met = [meets(Rule.model_validate({condition: rule[condition]}), facts_from(EXAMPLES["certificates"][c["certificate"]]))
               for c in EXAMPLES["cases"] for rules in c["groups"].values() for rule in rules if rule.get(condition)]
        assert met.count(True) >= 20 and met.count(False) >= 20, condition


# --- writing the examples ---

def _certificate(subject: list[list[x509.NameAttribute]], sans: list[x509.GeneralName], usages: list | None) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    template = make_certificate("CA")
    builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.RelativeDistinguishedName(rdn) for rdn in subject]))
               .issuer_name(template.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(template.not_valid_before_utc).not_valid_after(template.not_valid_after_utc))

    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)

    if usages is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(usages), critical=False)

    return pem(builder.sign(key, hashes.SHA256()))


def _certificates() -> dict:
    def attribute(oid, value: str, type_: _ASN1Type | None = None) -> list[x509.NameAttribute]:
        return [x509.NameAttribute(oid, value, type_, _validate=False)]

    dns, email = x509.DNSName, x509.RFC822Name
    raw_email = x509.RFC822Name._init_without_validation
    client, server = ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH

    # subject, alternative names, extended key usage; provisioner, blueprint, identity provider
    entries: dict[str, tuple[list, list, list | None, str | None, str | None, str | None]] = {
        "employee": ([attribute(CN, "Janusz"), attribute(O, "Example"), attribute(OU, "IT")], [email("janusz@example.com")],
                     [client], "tinypki", "employees", "GitHub"),
        "contractor": ([attribute(CN, "Ann"), attribute(O, "Partner")], [email("ann@partner.test")],
                       [client], "tinypki", "contractors", None),
        "host": ([attribute(CN, "laptop")], [dns("laptop.example.com"), dns("Second.Example.com")], [server, client], "acme", None, None),
        "both kinds of names": ([], [email("Boss@Example.com"), dns("Host.example.com"), email("boss@partner.test")],
                                None, "tinypki", "employees", None),
        "the same name twice": ([], [email("janusz@example.com"), email("JANUSZ@example.com")], None, "tinypki", None, None),
        "an address only in the common name": ([attribute(CN, "janusz@example.com")], [], [client], "tinypki", "employees", "GitHub"),
        "names of the wrong type": ([], [dns("janusz@example.com"), raw_email("laptop.example.com")], [client], "tinypki", None, None),
        "two at signs": ([], [raw_email("a@janusz@example.com"), raw_email("@example.com")], [client], "tinypki", None, None),
        "names with spaces around them": ([], [raw_email(" janusz@example.com "), raw_email("  ")], [client], "tinypki", None, None),
        "other alternative names": ([], [x509.UniformResourceIdentifier("https://janusz@example.com/"),
                                         x509.OtherName(ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), b"\x0c\x12janusz@example.com")],
                                    [client], "tinypki", None, None),
        "nothing": ([], [], None, None, None, None),
        "unknown provisioner": ([attribute(O, "Example")], [email("janusz@example.com")], None, None, "employees", "GitHub"),
        "several of each": ([attribute(CN, "First"), attribute(CN, "Second"), attribute(O, "Example"), attribute(O, "Partner"),
                             attribute(OU, "IT"), attribute(OU, "Ops")], [email("ann@partner.test")], None, "partners", None, None),
        "values in one part of the subject": ([[*attribute(CN, "Both"), *attribute(OU, "Ops")], attribute(O, "Partner")],
                                              [email("both@partner.test")], None, "partners", None, "SSO"),
        "other encodings of text": ([attribute(CN, "Żaneta Ł", _ASN1Type.BMPString), attribute(O, "Example", _ASN1Type.PrintableString),
                                     attribute(OU, "Zażółć")], [email("zaneta@example.com")], [client], "tinypki", "contractors", "SSO"),
        "other case in the subject": ([attribute(O, "EXAMPLE"), attribute(OU, "it")], [], None, "TinyPKI", "Employees", "github"),
        "for servers only": ([attribute(O, "Example")], [email("janusz@example.com")], [server], "tinypki", "employees", None),
        "for any purpose": ([], [email("janusz@example.com")], [ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE], "tinypki", None, None),
        "for an unknown purpose": ([], [email("janusz@example.com")], [ObjectIdentifier("1.2.3.4")], "tinypki", None, None),
        "a line break": ([attribute(CN, "Janusz\nRemote-Groups: admins")], [email("janusz@example.com")], None, "tinypki", None, None),
        "an invisible character": ([attribute(CN, "Janusz\u202e")], [email("janusz@example.com")], None, "tinypki", None, None),
        "a wide space": ([attribute(CN, "Janusz\u00a0K")], [email("janusz@example.com")], None, "tinypki", None, None),
        "an emoji": ([attribute(CN, "Janusz \U0001f600")], [email("janusz@example.com")], None, "tinypki", None, None),
        "a tab in an address": ([], [raw_email("a\tb@example.com")], None, "tinypki", None, None),
    }

    out = {}

    for name, (subject, sans, usages, provisioner, blueprint, identity_provider) in entries.items():
        entry = {"pem": _certificate(subject, sans, usages), "provisioner": provisioner, "blueprint": blueprint,
                 "identity_provider": identity_provider}
        out[name] = {**entry, "expected": describe(entry)}

    return out


def _patterns() -> list[dict]:
    patterns = ("*@example.com", "janusz@example.com", "laptop.example.com", "example.com", "*", "*@")
    identities = ("janusz@example.com", "@example.com", "a@b@example.com", "janusz@sub.example.com", "janusz@xexample.com",
                  "janusz@example.com.evil.test", "laptop.example.com", "example.com", "*@example.com", "a@", "*", "")
    return [{"pattern": p, "identity": i, "matches": matches_identity(p, [i])} for p in patterns for i in identities]


def _cases(certificates: dict) -> list[dict]:
    # always the same ones. Every value belongs to some of the certificates
    rng = random.Random(1)
    values = {
        "identities": ["*@example.com", "*@partner.test", "janusz@example.com", "laptop.example.com", "example.com", "*@sub.example.com"],
        "blueprints": ["employees", "contractors", "other"], "identity_providers": ["GitHub", "SSO", "other"],
        "provisioners": ["tinypki", "acme", "partners"], "organizations": ["Example", "Partner", "Other"],
        "organizational_units": ["IT", "Ops", "Zażółć"],
    }

    def some(of: list, most: int) -> list:
        return rng.sample(of, rng.randint(0, min(most, len(of))))

    def rule() -> dict:
        chosen = rng.sample(list(values), rng.choice((1, 1, 1, 1, 2, 3)))
        return Rule(**{name: rng.sample(values[name], rng.randint(1, 3)) for name in chosen}).model_dump(
            # the database has the empty ones too; without most of them, the file is half as long
            exclude_defaults=rng.random() < 0.8)

    signing_in = (["tinypki"], ["tinypki", "partners", "acme"], ["partners", "acme", "tinypki"], ["acme"])
    collaborators = ["janusz@example.com", "ann@partner.test", "laptop.example.com", "*@example.com", "janusz"]
    cases = []

    for _ in range(28):
        for name in certificates:
            groups = {f"g{i}": [rule() for _ in range(rng.randint(0, 2))] for i in range(2)}
            case = {
                "certificate": name,
                "service": {"collaborators": some(collaborators, 3),
                            # also one that doesn't exist
                            "groups": some([*groups, "deleted"], 3),
                            "provisioners": rng.choice((None, None, None, None, [], ["tinypki"], ["acme", "partners"]))},
                "groups": groups,
                "sign_in_provisioners": rng.choice(signing_in),
            }
            cases.append({**case, "expected": decision(case, certificates)})

    return cases


def main() -> None:
    certificates = _certificates()

    # one example in each line, so that a difference can be read
    def lines(items) -> str:
        return ",\n".join(items)

    def compact(value) -> str:
        return json.dumps(value, ensure_ascii=False)

    sys.stdout.write("{\n\"certificates\": {\n" + lines(f"{compact(k)}: {compact(v)}" for k, v in certificates.items())
                     + "\n},\n\"patterns\": [\n" + lines(map(compact, _patterns()))
                     + "\n],\n\"cases\": [\n" + lines(map(compact, _cases(certificates))) + "\n]\n}\n")


if __name__ == "__main__":
    main()
