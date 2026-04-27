"""
Twisted-specific convenience helpers.
"""
from __future__ import annotations
from typing import TYPE_CHECKING
from OpenSSL.crypto import FILETYPE_PEM
from twisted.internet import ssl
from ._core import parse_file
from ._object_types import Certificate, DHParameters, Key
if TYPE_CHECKING:
    from ._object_types import AbstractPEMObject

def certificateOptionsFromPEMs(pemObjects: list[AbstractPEMObject], **kw: object) -> ssl.CertificateOptions:
    pass

def certificateOptionsFromFiles(*pemFiles: str, **kw: object) -> ssl.CertificateOptions:
    pass
