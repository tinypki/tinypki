"""The address of the CRL: internal/crl.py."""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from app.internal.cached_upstream import CachedUpstreamResponse
from app.internal.crl import crl_idp_urls, crl_issuer, crl_url
from app.internal.exc import TinyPKIError
from app.routers import public_api_proxy

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def make_crl(key: ec.EllipticCurvePrivateKey, *extensions: x509.ExtensionType) -> bytes:
    builder = (x509.CertificateRevocationListBuilder().issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")]))
               .last_update(NOW).next_update(NOW + timedelta(days=1)))

    for extension in extensions:
        builder = builder.add_extension(extension, critical=False)

    return builder.sign(key, hashes.SHA256()).public_bytes(Encoding.DER)


def test_address_has_the_key_identifier():
    key = ec.generate_private_key(ec.SECP256R1())
    identifier = x509.SubjectKeyIdentifier.from_public_key(key.public_key()).digest.hex()
    url = f"https://pki.example.com/public/api/crl/{identifier}.crl"
    crl = make_crl(key, x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), x509.IssuingDistributionPoint(
        [x509.UniformResourceIdentifier(url)], None, False, False, None, False, False))
    assert (crl_issuer(crl), crl_url(crl), crl_idp_urls(crl)) == (identifier, url, [url])

    with pytest.raises(x509.ExtensionNotFound):
        crl_issuer(make_crl(key))


def test_only_the_crl_of_this_ca(monkeypatch):
    key = ec.generate_private_key(ec.SECP256R1())
    crl = make_crl(key, x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()))

    async def upstream(path: str) -> CachedUpstreamResponse:
        assert path == "/1.0/crl"
        return CachedUpstreamResponse(time_generated=NOW, status_code=200, type="application/pkix-crl", body=crl)

    monkeypatch.setattr(public_api_proxy, "cached_upstream_request", upstream)
    get = public_api_proxy.route_public_api_crl
    assert asyncio.run(get(crl_issuer(crl))).body == crl

    for other in ("00" * 20, crl_issuer(crl).upper(), crl_issuer(crl)[:-2], ""):
        with pytest.raises(TinyPKIError) as e:
            asyncio.run(get(other))
        assert e.value.status_code == 404
