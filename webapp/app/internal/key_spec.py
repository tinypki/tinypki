"""Kinds of keys that blueprints can ask for, in the notation <algorithm>[/<key size or curve>/<hash>]."""
from abc import ABC, abstractmethod

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.hashes import SHA256, SHA384, SHA512, HashAlgorithm
from cryptography.x509.oid import ObjectIdentifier, SignatureAlgorithmOID

type MLDSAPrivateKey = mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey
type PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | Ed25519PrivateKey | MLDSAPrivateKey

_HASHES: dict[str, type[SHA256 | SHA384 | SHA512]] = {"SHA-256": SHA256, "SHA-384": SHA384, "SHA-512": SHA512}


def _lookup[T](mapping: dict[str, T], name: str) -> T:
    if name not in mapping:
        raise ValueError(f"Unknown value: {name}")

    return mapping[name]


def _expect(what: str, actual: object, expected: object) -> None:
    if actual != expected:
        raise ValueError(f"Incorrect {what} in CSR.\n  Actual: {actual}.\n  Expected: {expected}")


class KeySpec(ABC):
    @abstractmethod
    def generate_private_key(self) -> PrivateKey: ...

    @abstractmethod
    def verify_csr(self, csr: x509.CertificateSigningRequest) -> None:
        """Raises ValueError if the CSR has another kind of key or signature."""

    @abstractmethod
    def create_hash_instance(self) -> SHA256 | SHA384 | SHA512 | None:
        """For signing a CSR with the key."""

    def rsa_padding(self) -> padding.PSS | None:
        """For signing a CSR with an RSA key; None: PKCS #1 v1.5."""
        return None

    @abstractmethod
    def to_dict(self) -> dict:
        """What the browser needs to generate the key."""

    def to_string(self) -> str:
        return "/".join(str(value) for value in self.to_dict().values())

    @staticmethod
    def from_string(spec: str) -> KeySpec:
        match spec.split("/"):
            case ["RSASSA-PKCS1-v1_5" | "RSA-PSS" as algorithm, key_size, hash_algorithm]:
                return RSAKeySpec(algorithm, int(key_size), hash_algorithm)
            case ["ECDSA", curve, hash_algorithm]:
                return ECDSAKeySpec(curve, hash_algorithm)
            case ["Ed25519"]:
                return Ed25519KeySpec()
            case ["ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" as algorithm]:
                return MLDSAKeySpec(algorithm)

        raise ValueError(f"No such algorithm is supported: {spec}")


class _KeySpecWithHash(KeySpec):
    def __init__(self, hash_algorithm: str):
        self.hash_algorithm = hash_algorithm
        self._hash_class = _lookup(_HASHES, hash_algorithm)

    def create_hash_instance(self) -> SHA256 | SHA384 | SHA512:
        return self._hash_class()

    def _verify_hash(self, actual: HashAlgorithm | None) -> None:
        _expect("hash algorithm", actual.name if actual else None, self._hash_class.name)


class RSAKeySpec(_KeySpecWithHash):
    _SIGNATURES = {
        "RSASSA-PKCS1-v1_5": {
            "SHA-256": SignatureAlgorithmOID.RSA_WITH_SHA256,
            "SHA-384": SignatureAlgorithmOID.RSA_WITH_SHA384,
            "SHA-512": SignatureAlgorithmOID.RSA_WITH_SHA512,
        },
        # one for all; the hash is in its parameters
        "RSA-PSS": dict.fromkeys(_HASHES, SignatureAlgorithmOID.RSASSA_PSS),
    }

    def __init__(self, algorithm: str, key_size: int, hash_algorithm: str):
        super().__init__(hash_algorithm)
        self.algorithm = algorithm
        self.key_size = key_size
        self._signature = _lookup(_lookup(self._SIGNATURES, algorithm), hash_algorithm)

    def generate_private_key(self) -> rsa.RSAPrivateKey:
        return rsa.generate_private_key(public_exponent=65537, key_size=self.key_size)

    def rsa_padding(self) -> padding.PSS | None:
        if self.algorithm != "RSA-PSS":
            return None

        # as browsers are asked to do it; Step CA accepts no other salt
        return padding.PSS(mgf=padding.MGF1(self._hash_class()), salt_length=padding.PSS.DIGEST_LENGTH)

    def verify_csr(self, csr: x509.CertificateSigningRequest) -> None:
        self._verify_hash(csr.signature_hash_algorithm)
        _expect("signature algorithm", csr.signature_algorithm_oid, self._signature)
        key = csr.public_key()

        if not isinstance(key, rsa.RSAPublicKey):
            raise ValueError("The key in the CSR isn't an RSA one.")

        _expect("key size", key.key_size, self.key_size)

    def to_dict(self) -> dict:
        return {"algorithm": self.algorithm, "key_size": self.key_size, "hash_algorithm": self.hash_algorithm}


class ECDSAKeySpec(_KeySpecWithHash):
    _CURVES: dict[str, type[ec.SECP256R1 | ec.SECP384R1 | ec.SECP521R1]] = {
        "P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}
    _SIGNATURES = {
        "SHA-256": SignatureAlgorithmOID.ECDSA_WITH_SHA256,
        "SHA-384": SignatureAlgorithmOID.ECDSA_WITH_SHA384,
        "SHA-512": SignatureAlgorithmOID.ECDSA_WITH_SHA512,
    }

    def __init__(self, curve: str, hash_algorithm: str):
        super().__init__(hash_algorithm)
        self.curve = curve
        self._curve_class = _lookup(self._CURVES, curve)
        self._signature = _lookup(self._SIGNATURES, hash_algorithm)

    def generate_private_key(self) -> ec.EllipticCurvePrivateKey:
        return ec.generate_private_key(self._curve_class())

    def verify_csr(self, csr: x509.CertificateSigningRequest) -> None:
        self._verify_hash(csr.signature_hash_algorithm)
        _expect("signature algorithm", csr.signature_algorithm_oid, self._signature)
        key = csr.public_key()

        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise ValueError("The key in the CSR isn't an elliptic curve one.")

        _expect("curve", key.curve.name, self._curve_class.name)

    def to_dict(self) -> dict:
        return {"algorithm": "ECDSA", "curve": self.curve, "hash_algorithm": self.hash_algorithm}


class Ed25519KeySpec(KeySpec):
    def create_hash_instance(self) -> None:
        return None

    def generate_private_key(self) -> Ed25519PrivateKey:
        return Ed25519PrivateKey.generate()

    def verify_csr(self, csr: x509.CertificateSigningRequest) -> None:
        _expect("signature algorithm", csr.signature_algorithm_oid, SignatureAlgorithmOID.ED25519)

        if not isinstance(csr.public_key(), Ed25519PublicKey):
            raise ValueError("The key in the CSR isn't an Ed25519 one.")

    def to_dict(self) -> dict:
        return {"algorithm": "Ed25519"}


class MLDSAKeySpec(KeySpec):
    """Post-quantum signatures (FIPS 204, RFC 9881)."""
    _PARAMETER_SETS: dict[str, tuple[type[MLDSAPrivateKey], type, ObjectIdentifier]] = {
        "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, SignatureAlgorithmOID.ML_DSA_44),
        "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, SignatureAlgorithmOID.ML_DSA_65),
        "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, SignatureAlgorithmOID.ML_DSA_87),
    }

    def __init__(self, algorithm: str):
        self.algorithm = algorithm
        self._private_key_class, self._public_key_class, self._signature = _lookup(self._PARAMETER_SETS, algorithm)

    def create_hash_instance(self) -> None:
        return None

    def generate_private_key(self) -> MLDSAPrivateKey:
        return self._private_key_class.generate()

    def verify_csr(self, csr: x509.CertificateSigningRequest) -> None:
        _expect("signature algorithm", csr.signature_algorithm_oid, self._signature)

        if not isinstance(csr.public_key(), self._public_key_class):
            raise ValueError(f"The key in the CSR isn't an {self.algorithm} one.")

    def to_dict(self) -> dict:
        return {"algorithm": self.algorithm}


# in the order in which the panel offers them
SUPPORTED_KEY_ALGORITHMS = [
    # Common; the first one is the default
    "ECDSA/P-384/SHA-384",
    "RSASSA-PKCS1-v1_5/2048/SHA-256",
    "RSASSA-PKCS1-v1_5/4096/SHA-256",

    # Other RSA
    "RSASSA-PKCS1-v1_5/3072/SHA-256",
    "RSASSA-PKCS1-v1_5/3072/SHA-384",
    "RSASSA-PKCS1-v1_5/4096/SHA-384",
    "RSA-PSS/2048/SHA-256",
    "RSA-PSS/3072/SHA-256",
    "RSA-PSS/3072/SHA-384",
    "RSA-PSS/4096/SHA-256",
    "RSA-PSS/4096/SHA-384",

    # Other ECDSA
    "ECDSA/P-256/SHA-256",
    "ECDSA/P-384/SHA-256",
    "ECDSA/P-521/SHA-512",

    # Ed25519
    "Ed25519",

    # Post-quantum, which only few browsers and systems can use so far
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
]
DEFAULT_KEY_ALGORITHM = SUPPORTED_KEY_ALGORITHMS[0]
