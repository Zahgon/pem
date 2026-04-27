"""
All supported PEM object types.
"""
from __future__ import annotations
import hashlib
from abc import ABCMeta
from base64 import b64decode
from functools import cached_property
from typing import ClassVar
_PEM_TO_CLASS: dict[bytes, type[AbstractPEMObject]] = {}

class AbstractPEMObject(metaclass=ABCMeta):
    """
    Base class for parsed objects.
    """
    _patterns: ClassVar[tuple[bytes, ...]] = NotImplemented
    _pem_bytes: bytes

    def __init__(self, pem_bytes: bytes | str):
        pass

    def __str__(self) -> str:
        pass

    def __repr__(self) -> str:
        pass

    def __eq__(self, other: object) -> bool:
        pass

    def __hash__(self) -> int:
        pass

    def __init_subclass__(cls) -> None:
        pass

    @cached_property
    def sha1_hexdigest(self) -> str:
        pass

    def as_bytes(self) -> bytes:
        pass

    def as_text(self) -> str:
        pass

    @cached_property
    def bytes_payload(self) -> bytes:
        pass

    @cached_property
    def text_payload(self) -> str:
        pass

    @cached_property
    def decoded_payload(self) -> bytes:
        pass

    @cached_property
    def meta_headers(self) -> dict[str, str]:
        pass

class Certificate(AbstractPEMObject):
    """
    A certificate.
    """
    _patterns = (b'CERTIFICATE',)

class OpenSSLTrustedCertificate(Certificate):
    """
    An OpenSSL "trusted certificate".

    .. versionadded:: 21.2.0
    """
    _patterns = (b'TRUSTED CERTIFICATE',)

class CertificateRequest(AbstractPEMObject):
    """
    A certificate signing request.

    .. versionadded:: 17.1.0
    """
    _patterns = (b'NEW CERTIFICATE REQUEST', b'CERTIFICATE REQUEST')

class CertificateRevocationList(AbstractPEMObject):
    """
    A certificate revocation list.

    .. versionadded:: 18.2.0
    """
    _patterns = (b'X509 CRL',)

class Key(AbstractPEMObject):
    """
    A key of unknown type.
    """

class PrivateKey(Key):
    """
    A private key of unknown type.

    .. versionadded:: 19.1.0
    """
    _patterns: ClassVar[tuple[bytes, ...]] = (b'PRIVATE KEY', b'ENCRYPTED PRIVATE KEY')

class PublicKey(Key):
    """
    A public key of unknown type.

    .. versionadded:: 19.1.0
    """
    _patterns = (b'PUBLIC KEY',)

class RSAPrivateKey(PrivateKey):
    """
    A private RSA key.
    """
    _patterns = (b'RSA PRIVATE KEY',)

class RSAPublicKey(PublicKey):
    """
    A public RSA key.

    .. versionadded:: 19.1.0
    """
    _patterns = (b'RSA PUBLIC KEY',)

class ECPrivateKey(PrivateKey):
    """
    A private EC key.

    .. versionadded:: 19.2.0
    """
    _patterns = (b'EC PRIVATE KEY',)

class DSAPrivateKey(PrivateKey):
    """
    A private DSA key.

    Also private DSA key in OpenSSH legacy PEM format.

    .. versionadded:: 21.1.0
    """
    _patterns = (b'DSA PRIVATE KEY',)

class DHParameters(AbstractPEMObject):
    """
    Diffie-Hellman parameters for DHE.
    """
    _patterns = (b'DH PARAMETERS',)

class OpenSSHPrivateKey(PrivateKey):
    """
    OpenSSH private key format

    .. versionadded:: 19.3.0
    """
    _patterns = (b'OPENSSH PRIVATE KEY',)

class SSHPublicKey(PublicKey):
    """
    A public key in SSH :rfc:`4716` format.

    The Secure Shell (SSH) Public Key File Format.

    .. versionadded:: 21.1.0
    """
    _patterns = (b'SSH2 PUBLIC KEY',)

class SSHCOMPrivateKey(PrivateKey):
    """
    A private key in SSH.COM / Tectia format.

    .. versionadded:: 21.1.0
    """
    _patterns = (b'SSH2 ENCRYPTED PRIVATE KEY',)

class OpenPGPPublicKey(PublicKey):
    """
    An :rfc:`4880` armored OpenPGP public key.

    .. versionadded:: 23.1.0
    """
    _patterns = (b'PGP PUBLIC KEY BLOCK',)

class OpenPGPPrivateKey(PrivateKey):
    """
    An :rfc:`4880` armored OpenPGP private key.

    .. versionadded:: 23.1.0
    """
    _patterns = (b'PGP PRIVATE KEY BLOCK',)
