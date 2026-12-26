from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12

from app.internal.exc import InvalidCSR
from app.internal.issue_pkcs12 import make_pkcs12
from app.internal.key_spec import DEFAULT_KEY_ALGORITHM, SUPPORTED_KEY_ALGORITHMS, KeySpec
from app.stepapi.sign import CSR
from .certificates import make_certificate

CN, SANS = "janusz", ["email:janusz@example.com"]
# generating longer RSA keys takes seconds
QUICK = [a for a in SUPPORTED_KEY_ALGORITHMS if "/3072/" not in a and "/4096/" not in a]


@pytest.mark.parametrize("spec", SUPPORTED_KEY_ALGORITHMS)
def test_notation(spec):
    assert KeySpec.from_string(spec).to_string() == spec


@pytest.mark.parametrize("spec", [
    "", "RSA", "ECDSA", "ECDSA/P-256", "ECDSA/P-224/SHA-256", "ECDSA/P-256/SHA-1", "RSA-PSS/2048/MD5", "RSA-PSS/many/SHA-256", "Ed448"])
def test_unknown_notation(spec):
    with pytest.raises(ValueError):
        KeySpec.from_string(spec)


def make_csr(spec: str = DEFAULT_KEY_ALGORITHM, cn: str = CN, sans: list[str] = SANS) -> str:
    csr = CSR(cn=cn, sans=sans)
    csr.generate(KeySpec.from_string(spec))
    return csr.csr_pem


def read_csr(csr_pem: str, spec: str = DEFAULT_KEY_ALGORITHM) -> CSR:
    return CSR.from_pem(csr_pem, required_cn=CN, required_sans=SANS, required_key_algorithm=spec)


@pytest.mark.parametrize("spec", QUICK)
def test_csr_fits_only_its_own_kind_of_key(spec):
    csr_pem = make_csr(spec)
    assert x509.load_pem_x509_csr(csr_pem.encode()).is_signature_valid
    read_csr(csr_pem, spec)

    for other in QUICK:
        if other != spec:
            with pytest.raises(InvalidCSR):
                read_csr(csr_pem, other)


@pytest.mark.parametrize("csr", [
    dict(cn="somebody"), dict(sans=["email:somebody@example.com"]), dict(sans=[*SANS, "dns:example.com"])])
def test_csr_with_other_names(csr):
    with pytest.raises(InvalidCSR):
        read_csr(make_csr(**csr))


def test_csr_that_is_not_one():
    with pytest.raises(InvalidCSR):
        read_csr("nonsense")


def test_pkcs12():
    spec = KeySpec.from_string(DEFAULT_KEY_ALGORITHM)
    key, ca = spec.generate_private_key(), make_certificate("CA")
    cert = make_certificate(CN, key=key)
    data = make_pkcs12(SimpleNamespace(cert=cert, chain=[cert, ca]), key, "password")
    loaded = pkcs12.load_pkcs12(data, b"password")
    assert loaded.cert.certificate == cert
    assert ca in [c.certificate for c in loaded.additional_certs]
    assert loaded.key.private_numbers() == key.private_numbers()

    with pytest.raises(ValueError):
        pkcs12.load_pkcs12(data, b"another")
