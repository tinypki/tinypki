from cryptography.hazmat import asn1
from cryptography.hazmat.bindings._rust import pkcs12 as unchecked_pkcs12
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, KeySerializationEncryption, NoEncryption, PrivateFormat, pkcs12

from .key_spec import PrivateKey
from ..stepapi.sign import SignedCertificate


@asn1.sequence
class _PrivateKeyInfo:
    """PKCS #8"""
    version: int
    algorithm: asn1.TLV
    private_key: bytes


class _KeyWithCurve:
    """
    An ECDSA key that names its curve a second time, inside of the key, as OpenSSL's own format does. It's optional, and cryptography
    leaves it out, but Ubuntu's importer (gcr) can't read the key without it: it says that the password is wrong.
    """

    def __init__(self, key: ec.EllipticCurvePrivateKey):
        self._key = key

    def public_key(self) -> ec.EllipticCurvePublicKey:
        return self._key.public_key()

    def private_bytes(self, encoding: Encoding, private_format: PrivateFormat, encryption: KeySerializationEncryption) -> bytes:
        """Only what is needed for PKCS#12, which encrypts the key itself: DER, PKCS #8, not encrypted."""
        info = asn1.decode_der(_PrivateKeyInfo, self._key.private_bytes(encoding, private_format, encryption))
        with_curve = self._key.private_bytes(Encoding.DER, PrivateFormat.TraditionalOpenSSL, NoEncryption())
        return asn1.encode_der(_PrivateKeyInfo(version=info.version, algorithm=info.algorithm, private_key=with_curve))


def make_pkcs12(signed: SignedCertificate, private_key: PrivateKey, password: str, name: str | None) -> bytes:
    """name: what systems list the certificate as"""
    # old algorithms, which every system can import. The file isn't kept anywhere, and its password is random
    encryption = (
        PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(50000)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(password.encode("utf-8"))
    )

    # What pkcs12.serialize_key_and_certificates() calls after checking the type of the key. It can write any, but the check doesn't
    # let ML-DSA (cryptography 51) and _KeyWithCurve through
    return unchecked_pkcs12.serialize_key_and_certificates(
        name=name.encode("utf-8") if name else None,
        key=_KeyWithCurve(private_key) if isinstance(private_key, ec.EllipticCurvePrivateKey) else private_key,  # type: ignore[arg-type]
        cert=signed.cert,
        # the first one is the certificate itself
        cas=signed.chain[1:],
        encryption_algorithm=encryption,
    )
