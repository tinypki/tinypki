import os

from cryptography.hazmat.bindings._rust import pkcs12 as unchecked_pkcs12
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import PrivateFormat, pkcs12

from .key_spec import PrivateKey
from ..stepapi.sign import SignedCertificate


def make_pkcs12(signed: SignedCertificate, private_key: PrivateKey, password: str) -> bytes:
    # old algorithms, which every system can import. The file isn't kept anywhere, and its password is random
    encryption = (
        PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(50000)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(password.encode("utf-8"))
    )

    # What pkcs12.serialize_key_and_certificates() calls after checking the type of the key. It can write any, but the check doesn't
    # let ML-DSA through (cryptography 51): use the public function once it does
    return unchecked_pkcs12.serialize_key_and_certificates(
        name=os.urandom(8).hex().encode("ascii"),
        key=private_key,  # type: ignore[arg-type]
        cert=signed.cert,
        # the first one is the certificate itself
        cas=signed.chain[1:],
        encryption_algorithm=encryption,
    )
