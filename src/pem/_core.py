"""
Framework agnostic PEM file parsing functions.
"""
from __future__ import annotations
import re
from pathlib import Path
from ._object_types import _PEM_TO_CLASS, AbstractPEMObject
_PEM_RE = re.compile(b'----[- ]BEGIN (' + b'|'.join(_PEM_TO_CLASS) + b')[- ]----\r?\n(?P<payload>.+?)\r?\n----[- ]END \\1[- ]----\r?\n?', re.DOTALL)

def parse(pem_str: bytes | str) -> list[AbstractPEMObject]:
    pass

def parse_file(file_name: str | Path) -> list[AbstractPEMObject]:
    pass
