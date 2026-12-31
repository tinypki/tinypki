import subprocess
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, load_der_private_key, load_pem_private_key, pkcs12,
)
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import NameOID

from app.internal import issue_pkcs12
from app.internal.exc import InvalidCSR
from app.internal.issue_pkcs12 import make_pkcs12
from app.internal.key_spec import DEFAULT_KEY_ALGORITHM, SUPPORTED_KEY_ALGORITHMS, KeySpec
from app.internal.san_utils import map_san
from app.stepapi.sign import CSR
from .certificates import make_certificate

CN, SANS = "janusz", ["email:janusz@example.com"]
# generating longer RSA keys takes seconds
QUICK = [a for a in SUPPORTED_KEY_ALGORITHMS if "/3072/" not in a and "/4096/" not in a]


@pytest.mark.parametrize("spec", SUPPORTED_KEY_ALGORITHMS)
def test_notation(spec):
    assert KeySpec.from_string(spec).to_string() == spec


@pytest.mark.parametrize("spec", [
    "", "RSA", "ECDSA", "ECDSA/P-256", "ECDSA/P-224/SHA-256", "ECDSA/P-256/SHA-1", "RSA-PSS/2048/MD5", "RSA-PSS/many/SHA-256", "Ed448",
    "ML-DSA", "ML-DSA-66", "ML-DSA-65/SHA-256"])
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


@pytest.mark.parametrize("encoding, tag, fits", [
    ("UTF8String", 0x0C, True), ("PrintableString", 0x13, True),
    # the same text for the webapp, but not for Step CA
    ("OCTET STRING", 0x04, False), ("T61String", 0x14, False)])
def test_encoding_of_the_common_name(encoding, tag, fits):
    spec = KeySpec.from_string(DEFAULT_KEY_ALGORITHM)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CN, _ASN1Type(tag))])
    csr = x509.CertificateSigningRequestBuilder().subject_name(name).add_extension(
        x509.SubjectAlternativeName([map_san(san) for san in SANS]), critical=False
    ).sign(spec.generate_private_key(), spec.create_hash_instance()).public_bytes(Encoding.PEM).decode()

    if fits:
        assert read_csr(csr).cn == CN
    else:
        with pytest.raises(InvalidCSR, match="UTF8String"):
            read_csr(csr)


def test_csr_that_is_not_one():
    with pytest.raises(InvalidCSR):
        read_csr("nonsense")


@pytest.mark.parametrize("algorithm", [DEFAULT_KEY_ALGORITHM, "RSA-PSS/2048/SHA-256", "Ed25519"])
def test_pkcs12(algorithm):
    spec = KeySpec.from_string(algorithm)
    key, ca = spec.generate_private_key(), make_certificate("CA")
    cert = make_certificate(CN, key=key)
    data = make_pkcs12(SimpleNamespace(cert=cert, chain=[cert, ca]), key, "password", CN)
    loaded = pkcs12.load_pkcs12(data, b"password")
    assert loaded.cert.certificate == cert
    assert [c.certificate for c in loaded.additional_certs] == [ca]
    assert loaded.key.public_key() == key.public_key()

    with pytest.raises(ValueError):
        pkcs12.load_pkcs12(data, b"another")


@pytest.mark.parametrize("name", ['Jan "Janek" Łoś', None])
def test_name_in_pkcs12(name):
    key = KeySpec.from_string(DEFAULT_KEY_ALGORITHM).generate_private_key()
    cert = make_certificate(CN, key=key)
    loaded = pkcs12.load_pkcs12(make_pkcs12(SimpleNamespace(cert=cert, chain=[cert]), key, "password", name), b"password")
    assert loaded.cert.friendly_name == (name and name.encode())


@pytest.mark.parametrize("curve, oid", [
    ("P-256/SHA-256", "06082a8648ce3d030107"), ("P-384/SHA-384", "06052b81040022"), ("P-521/SHA-512", "06052b81040023")])
def test_ecdsa_key_in_pkcs12_has_its_curve(curve, oid, monkeypatch):
    """Ubuntu's importer can't read it otherwise."""
    monkeypatch.setattr(issue_pkcs12, "unchecked_pkcs12", SimpleNamespace(serialize_key_and_certificates=lambda **options: options["key"]))
    key = KeySpec.from_string(f"ECDSA/{curve}").generate_private_key()
    cert = make_certificate(CN, key=key)
    written = make_pkcs12(SimpleNamespace(cert=cert, chain=[cert]), key, "password", CN)
    data = written.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
    secret = key.private_numbers().private_value.to_bytes((key.key_size + 7) // 8)
    # the curve follows the secret number, as [0]
    assert secret + bytes([0xA0, len(oid) // 2]) + bytes.fromhex(oid) in data
    assert load_der_private_key(data, None).private_numbers() == key.private_numbers()


@pytest.mark.parametrize("algorithm", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_pkcs12_with_a_post_quantum_key(algorithm):
    """Which cryptography can write, but not read yet."""
    key, ca = KeySpec.from_string(algorithm).generate_private_key(), make_certificate("CA")
    cert = make_certificate(CN, key=key)
    data = make_pkcs12(SimpleNamespace(cert=cert, chain=[cert, ca]), key, "password", CN)

    def read(password: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["openssl", "pkcs12", "-provparam", "ml-dsa.output_formats=seed-only", "-legacy", "-nodes", "-info",
             "-passin", f"pass:{password}"],
            input=data, capture_output=True)

    content = read("password")
    assert load_pem_private_key(content.stdout, None).public_key() == key.public_key()
    assert x509.load_pem_x509_certificates(content.stdout) == [cert, ca]
    assert b"MAC: sha1" in content.stderr
    assert b"pbeWithSHA1And3-KeyTripleDES-CBC, Iteration 50000" in content.stderr
    assert read("another").returncode != 0
