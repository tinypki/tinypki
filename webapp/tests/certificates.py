"""Certificates and CSRs for the tests."""
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from app.internal.key_spec import PrivateKey
from app.internal.san_utils import map_san


def make_certificate(cn: str = "Test", sans: tuple[str, ...] = (), *extensions: tuple[x509.ExtensionType, bool],
                     key: PrivateKey | None = None) -> x509.Certificate:
    """Self-signed. Extensions are given with whether they are critical."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1)))

    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([map_san(s) for s in sans]), critical=False)

    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical=critical)

    return builder.sign(key, hashes.SHA256() if isinstance(key, (ec.EllipticCurvePrivateKey, rsa.RSAPrivateKey)) else None)


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(Encoding.PEM).decode("ascii")
