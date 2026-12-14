"""Inspect compiled Python bytecode (.pyc) the way a reverser would.

A ``.pyc`` file is a 16-byte header (magic, flags, timestamp, source size)
followed by a ``marshal``-encoded code object.  This module builds such a
blob from a sample source string, then takes it apart again: it lists the
code object's constants and names and disassembles it with :mod:`dis`.
Nothing is executed from the blob being inspected -- ``marshal.loads``
reconstructs the code object and ``dis`` only *reads* it.
"""

from __future__ import annotations

import dis
import importlib.util
import io
import marshal
import struct
import types
from dataclasses import dataclass, field

PYC_HEADER_SIZE = 16
SAMPLE_SOURCE = '''\
SECRET_MARKER = "ReverseForgeSample727"
MAGIC_NUMBER_VALUE = 12648430  # 0xC0FFEE


def check_marker(value):
    """Return the magic number only for the exact marker string."""
    if value == SECRET_MARKER:
        return MAGIC_NUMBER_VALUE
    return 0
'''

# Header layout (timestamp-based invalidation): magic, bit field,
# source mtime, source size -- all little-endian uint32 (magic is 4 bytes).
_PYC_HEADER = struct.Struct("<4sIII")


@dataclass
class CodeSummary:
    name: str
    filename: str
    first_lineno: int
    argcount: int
    kwonlyargcount: int
    nlocals: int
    stacksize: int
    flags: int
    consts: list = field(default_factory=list)
    names: list = field(default_factory=list)
    varnames: list = field(default_factory=list)


@dataclass
class PycInspection:
    summary: CodeSummary
    disassembly: str
    blob: bytes


def iter_code_objects(code: types.CodeType):
    """Yield *code* and every nested code object in its constants."""
    yield code
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            yield from iter_code_objects(const)


def summarize_code(code: types.CodeType) -> CodeSummary:
    """Summarise one code object (top level only)."""
    return CodeSummary(
        name=code.co_name,
        filename=code.co_filename,
        first_lineno=code.co_firstlineno,
        argcount=code.co_argcount,
        kwonlyargcount=code.co_kwonlyargcount,
        nlocals=code.co_nlocals,
        stacksize=code.co_stacksize,
        flags=code.co_flags,
        consts=list(code.co_consts),
        names=list(code.co_names),
        varnames=list(code.co_varnames),
    )


def all_constants(code: types.CodeType) -> list:
    """Return constants from *code* and all nested code objects."""
    result: list = []
    for nested in iter_code_objects(code):
        result.extend(nested.co_consts)
    return result


def compile_source(source: str = SAMPLE_SOURCE) -> types.CodeType:
    """Compile *source* to a code object with a recognisable filename."""
    return compile(source, "<reverseforge-sample>", "exec")  # noqa: S102 - the point of the demo


def code_to_pyc_blob(code: types.CodeType, source: str = SAMPLE_SOURCE) -> bytes:
    """Wrap *code* in a .pyc-style header + marshal payload."""
    header = _PYC_HEADER.pack(
        importlib.util.MAGIC_NUMBER,
        0,  # bit field: timestamp-based invalidation
        1_700_000_000,  # fixed source mtime, for reproducible blobs
        len(source.encode("utf-8")),
    )
    return header + marshal.dumps(code)


def make_pyc_blob(source: str = SAMPLE_SOURCE) -> bytes:
    """Compile *source* and return a complete .pyc-like blob."""
    return code_to_pyc_blob(compile_source(source), source)


def load_code_from_pyc(data: bytes) -> types.CodeType:
    """Validate a .pyc blob's magic and unmarshal its code object."""
    if len(data) < PYC_HEADER_SIZE:
        raise ValueError(f"truncated .pyc: {len(data)} bytes, need at least 16")
    magic = data[:4]
    if magic != importlib.util.MAGIC_NUMBER:
        raise ValueError(
            f"bad .pyc magic {magic.hex()}: expected "
            f"{importlib.util.MAGIC_NUMBER.hex()} (this interpreter)"
        )
    code = marshal.loads(data[PYC_HEADER_SIZE:])
    if not isinstance(code, types.CodeType):
        raise ValueError("pyc payload did not unmarshal to a code object")
    return code


def disassemble_code(code: types.CodeType) -> str:
    """Disassemble *code* (including nested functions) to text."""
    out = io.StringIO()
    dis.dis(code, file=out)
    return out.getvalue()


def inspect_pyc_bytes(data: bytes) -> PycInspection:
    """Inspect a .pyc blob: summary + disassembly + the blob itself."""
    code = load_code_from_pyc(data)
    return PycInspection(
        summary=summarize_code(code),
        disassembly=disassemble_code(code),
        blob=data,
    )


def inspect_source(source: str = SAMPLE_SOURCE) -> PycInspection:
    """Compile *source* to a .pyc blob and inspect that blob."""
    return inspect_pyc_bytes(make_pyc_blob(source))


def format_summary(summary: CodeSummary) -> str:
    """Render a :class:`CodeSummary` as readable lines."""
    lines = [
        f"Code object: {summary.name} (file={summary.filename}, "
        f"first line={summary.first_lineno})",
        f"Args={summary.argcount} kwonly={summary.kwonlyargcount} "
        f"locals={summary.nlocals} stacksize={summary.stacksize} flags={summary.flags}",
        "Names: " + ", ".join(summary.names),
        "VarNames: " + ", ".join(summary.varnames),
        "Constants:",
    ]
    for const in summary.consts:
        if isinstance(const, types.CodeType):
            # repr() embeds a memory address; show a stable description.
            lines.append(
                f"  <code object {const.co_name}, file {const.co_filename!r}, "
                f"line {const.co_firstlineno}>"
            )
        else:
            lines.append(f"  {const!r}")
    return "\n".join(lines)
