"""Minimal PE (Windows) and ELF (Linux/Unix) header parsers.

This module is deliberately educational: it reads only the fixed file
headers, section tables and (for ELF) program headers.  It does not load
or execute the files it inspects.  It can also *generate* tiny, valid
PE32+ and ELF64 fixtures byte-by-byte with :mod:`struct`, so the demo is
self-contained and does not depend on a sample binary being present.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class SectionInfo:
    """One section (PE) or section header (ELF)."""

    name: str
    virtual_address: int
    virtual_size: int
    file_offset: int
    file_size: int
    characteristics: int = 0  # PE characteristics, or ELF sh_flags


@dataclass
class SegmentInfo:
    """One ELF program header (PE files have no separate segment table)."""

    type_name: str
    file_offset: int
    virtual_address: int
    file_size: int
    memory_size: int
    flags: int


@dataclass
class BinaryInfo:
    """Everything the parsers recovered from a file's headers."""

    fmt: str  # "PE", "ELF", or "Unknown"
    magic_hex: str
    is_64_bit: bool = False
    endian: str = "little"
    machine: str = "unknown"
    machine_code: int = 0
    entry_point: int = 0
    image_base: int | None = None
    timestamp: int | None = None  # PE TimeDateStamp; ELF headers have none
    timestamp_iso: str | None = None
    header_size: int = 0
    sections: list[SectionInfo] = field(default_factory=list)
    segments: list[SegmentInfo] = field(default_factory=list)
    detail: str = ""  # e.g. "PE32+", "ELF64", "EXEC"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

_PE_MACHINES = {
    0x014C: "I386",
    0x8664: "AMD64 (x86-64)",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0xAA64: "ARM64 (AArch64)",
    0x0200: "IA64",
}

_ELF_MACHINES = {
    0: "None",
    3: "EM_386 (x86)",
    0x3E: "EM_X86_64",
    40: "EM_ARM",
    62: "EM_X86_64",
    183: "EM_AARCH64",
}

_ELF_TYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN (shared object/pie)", 4: "CORE"}
_ELF_SEGMENTS = {0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP", 4: "PT_NOTE"}


def _cstr(raw: bytes) -> str:
    """Decode a NUL-terminated / NUL-padded name field."""
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def format_timestamp(timestamp: int | None) -> str | None:
    """Format a Unix timestamp as ISO-8601 UTC, or None if not meaningful."""
    if timestamp is None or timestamp <= 0:
        return None
    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _need(data: bytes, offset: int, size: int, what: str) -> None:
    if offset < 0 or offset + size > len(data):
        raise ValueError(
            f"truncated file: need {size} bytes for {what} at offset "
            f"{offset:#x}, file is {len(data)} bytes"
        )


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


# ---------------------------------------------------------------------------
# PE parsing
# ---------------------------------------------------------------------------


def parse_pe(data: bytes) -> BinaryInfo:
    """Parse the DOS + COFF + optional + section headers of a PE file."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("not a PE file: missing MZ DOS magic")
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    _need(data, e_lfanew, 4 + 20, "PE signature / COFF header")
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"bad PE signature at {e_lfanew:#x}")

    coff = e_lfanew + 4
    (
        machine,
        n_sections,
        timestamp,
        _sym_ptr,
        _n_syms,
        opt_size,
        _characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, coff)

    opt = coff + 20
    _need(data, opt, opt_size, "PE optional header")
    (opt_magic,) = struct.unpack_from("<H", data, opt)
    is_64 = opt_magic == 0x20B  # PE32+; 0x10B is PE32
    if opt_magic not in (0x10B, 0x20B):
        raise ValueError(f"unknown PE optional-header magic {opt_magic:#06x}")

    (entry_point,) = struct.unpack_from("<I", data, opt + 16)
    if is_64:
        (image_base,) = struct.unpack_from("<Q", data, opt + 24)
    else:
        (image_base,) = struct.unpack_from("<I", data, opt + 28)

    sections: list[SectionInfo] = []
    sec_off = opt + opt_size
    for i in range(n_sections):
        at = sec_off + i * 40
        _need(data, at, 40, f"section header {i}")
        name_raw, vsize, vaddr, raw_size, raw_ptr = struct.unpack_from(
            "<8sIIII", data, at
        )
        (chars,) = struct.unpack_from("<I", data, at + 36)
        sections.append(
            SectionInfo(
                name=_cstr(name_raw),
                virtual_address=vaddr,
                virtual_size=vsize,
                file_offset=raw_ptr,
                file_size=raw_size,
                characteristics=chars,
            )
        )

    return BinaryInfo(
        fmt="PE",
        magic_hex=data[:2].hex(),
        is_64_bit=is_64,
        endian="little",
        machine=_PE_MACHINES.get(machine, f"unknown ({machine:#06x})"),
        machine_code=machine,
        entry_point=entry_point,
        image_base=image_base,
        timestamp=timestamp,
        timestamp_iso=format_timestamp(timestamp),
        header_size=sec_off + n_sections * 40,
        sections=sections,
        detail="PE32+" if is_64 else "PE32",
    )


# ---------------------------------------------------------------------------
# ELF parsing
# ---------------------------------------------------------------------------


def parse_elf(data: bytes) -> BinaryInfo:
    """Parse the ELF header, program headers and section headers."""
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file: missing \\x7fELF magic")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ValueError(f"bad ELF ident: class={ei_class} data={ei_data}")
    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    endian_name = "little" if ei_data == 1 else "big"

    if is_64:
        _need(data, 0, 64, "ELF64 header")
        (
            _ident,
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(f"{endian}16sHHIQQQIHHHHHH", data, 0)
    else:
        _need(data, 0, 52, "ELF32 header")
        (
            _ident,
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(f"{endian}16sHHIIIIIHHHHHH", data, 0)

    # --- program headers (segments) -------------------------------------
    segments: list[SegmentInfo] = []
    for i in range(e_phnum):
        at = e_phoff + i * e_phentsize
        if is_64:
            _need(data, at, 56, f"program header {i}")
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = (
                struct.unpack_from(f"{endian}IIQQQQQQ", data, at)
            )
        else:
            _need(data, at, 32, f"program header {i}")
            p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, _align = (
                struct.unpack_from(f"{endian}IIIIIIII", data, at)
            )
        segments.append(
            SegmentInfo(
                type_name=_ELF_SEGMENTS.get(p_type, f"type={p_type}"),
                file_offset=p_offset,
                virtual_address=p_vaddr,
                file_size=p_filesz,
                memory_size=p_memsz,
                flags=p_flags,
            )
        )

    # --- section headers --------------------------------------------------
    raw_sections: list[tuple[int, int, int, int, int, int]] = []  # name,type,flags,addr,off,size
    for i in range(e_shnum):
        at = e_shoff + i * e_shentsize
        if is_64:
            _need(data, at, 64, f"section header {i}")
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = (
                struct.unpack_from(f"{endian}IIQQQQ", data, at)
            )
        else:
            _need(data, at, 40, f"section header {i}")
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = (
                struct.unpack_from(f"{endian}IIIIII", data, at)
            )
        raw_sections.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))

    # Section names live in the .shstrtab section; resolve them via shstrndx.
    shstrtab = b""
    if 0 <= e_shstrndx < len(raw_sections):
        _n, _t, _f, _a, str_off, str_size = raw_sections[e_shstrndx]
        if 0 <= str_off < len(data):
            shstrtab = data[str_off : str_off + str_size]

    def _sec_name(name_offset: int) -> str:
        if not shstrtab or name_offset >= len(shstrtab):
            return ""
        return _cstr(shstrtab[name_offset:])

    sections = [
        SectionInfo(
            name=_sec_name(sh_name),
            virtual_address=sh_addr,
            virtual_size=sh_size,
            file_offset=sh_offset,
            file_size=sh_size,
            characteristics=sh_flags,
        )
        for (sh_name, _sh_type, sh_flags, sh_addr, sh_offset, sh_size) in raw_sections
    ]

    return BinaryInfo(
        fmt="ELF",
        magic_hex=data[:4].hex(),
        is_64_bit=is_64,
        endian=endian_name,
        machine=_ELF_MACHINES.get(e_machine, f"unknown ({e_machine})"),
        machine_code=e_machine,
        entry_point=e_entry,
        image_base=None,
        timestamp=None,  # the ELF header carries no timestamp field
        timestamp_iso=None,
        header_size=64 if is_64 else 52,
        sections=sections,
        segments=segments,
        detail=f"ELF{'64' if is_64 else '32'} {_ELF_TYPES.get(e_type, e_type)}",
    )


# ---------------------------------------------------------------------------
# Dispatch + formatting
# ---------------------------------------------------------------------------


def parse_binary(data: bytes) -> BinaryInfo:
    """Detect the format from the magic bytes and parse accordingly.

    Files that are neither PE nor ELF are reported as ``Unknown`` instead
    of raising, so that ``analyze`` can still describe any file.
    """
    if data[:2] == b"MZ":
        return parse_pe(data)
    if data[:4] == b"\x7fELF":
        return parse_elf(data)
    return BinaryInfo(fmt="Unknown", magic_hex=data[:4].hex(), detail="unrecognised magic")


def parse_binary_file(path: str | Path) -> BinaryInfo:
    """Read *path* and parse its headers (see :func:`parse_binary`)."""
    return parse_binary(Path(path).read_bytes())


def format_binary_info(info: BinaryInfo) -> str:
    """Render a :class:`BinaryInfo` as a short human-readable report."""
    lines = [f"Format: {info.detail or info.fmt}"]
    lines.append(f"Magic:  {info.magic_hex}")
    lines.append(
        f"Machine: {info.machine} (code {info.machine_code:#x})"
    )
    lines.append(
        f"Class:  {'64-bit' if info.is_64_bit else '32-bit'}, {info.endian}-endian"
    )
    lines.append(f"Entry point: {info.entry_point:#x}")
    if info.image_base is not None:
        lines.append(f"Image base:  {info.image_base:#x}")
    if info.timestamp is not None:
        stamp = f"{info.timestamp}"
        if info.timestamp_iso:
            stamp += f" ({info.timestamp_iso})"
        lines.append(f"Timestamp: {stamp}")
    if info.segments:
        lines.append("Segments:")
        for seg in info.segments:
            lines.append(
                f"  {seg.type_name:<12} vaddr={seg.virtual_address:#x} "
                f"file=[{seg.file_offset:#x} +{seg.file_size:#x}] "
                f"memsz={seg.memory_size:#x} flags={seg.flags}"
            )
    if info.sections:
        lines.append("Sections:")
        for sec in info.sections:
            lines.append(
                f"  {sec.name or '(null)':<12} VA={sec.virtual_address:#x} "
                f"vsize={sec.virtual_size:#x} file=[{sec.file_offset:#x} +{sec.file_size:#x}]"
            )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Self-generated fixtures (struct-packed, byte-by-byte)
# ---------------------------------------------------------------------------

PE_FIXTURE_TIMESTAMP = 1_700_000_000  # 2023-11-14T22:13:20+00:00
ELF_FIXTURE_ENTRY = 0x401000


def make_pe_fixture(timestamp: int = PE_FIXTURE_TIMESTAMP) -> bytes:
    """Build a minimal, structurally valid PE32+ (AMD64) file in memory.

    Layout: 64-byte DOS header (``e_lfanew`` = 64), PE signature, 20-byte
    COFF header, 240-byte PE32+ optional header, two 40-byte section
    headers (``.text`` / ``.rdata``), then the raw section bytes.
    """
    text_raw = b"\x48\x31\xc9\xb8\x01\x00\x00\x00\x0f\x05\xc3" + b"\x00" * 53
    assert len(text_raw) == 64
    rdata_raw = (b"ReverseForgePE\x00BuildId-PE32plus\x00" + b"\x00" * 96)[:96]

    text_offset, rdata_offset = 0x200, 0x240
    buf = bytearray(rdata_offset + len(rdata_raw))

    # DOS header: "MZ" + e_lfanew at 0x3C pointing at offset 64.
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 64)

    # PE signature + COFF header.
    coff = 64 + 4
    buf[64 : 64 + 4] = b"PE\x00\x00"
    struct.pack_into(
        "<HHIIIHH", buf, coff, 0x8664, 2, timestamp, 0, 0, 240, 0x0022
    )

    # PE32+ optional header (240 bytes: 112 fixed + 16 data directories).
    opt = coff + 20
    struct.pack_into("<H", buf, opt + 0, 0x20B)  # Magic: PE32+
    struct.pack_into("<I", buf, opt + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", buf, opt + 20, 0x1000)  # BaseOfCode
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", buf, opt + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", buf, opt + 36, 0x200)  # FileAlignment

    # Section headers.
    sec = opt + 240
    for i, (name, vsize, vaddr, raw_size, raw_ptr, chars) in enumerate(
        [
            (b".text", len(text_raw.strip(b"\x00")) or 1, 0x1000, len(text_raw), text_offset, 0x60000020),
            (b".rdata", len(rdata_raw.rstrip(b"\x00")), 0x2000, len(rdata_raw), rdata_offset, 0x40000040),
        ]
    ):
        struct.pack_into(
            "<8sIIIIIIHHI",
            buf,
            sec + i * 40,
            name.ljust(8, b"\x00")[:8],
            vsize,
            vaddr,
            raw_size,
            raw_ptr,
            0,
            0,
            0,
            0,
            chars,
        )

    buf[text_offset : text_offset + len(text_raw)] = text_raw
    buf[rdata_offset : rdata_offset + len(rdata_raw)] = rdata_raw
    return bytes(buf)


def make_elf_fixture(entry: int = ELF_FIXTURE_ENTRY) -> bytes:
    """Build a minimal ELF64 x86-64 EXEC file in memory.

    Layout: 64-byte ELF header, one 56-byte PT_LOAD program header,
    ``.text`` bytes, a ``.shstrtab`` string table, then three 64-byte
    section headers (null, .text, .shstrtab).
    """
    text = b"\x48\x31\xd2\xb8\x01\x00\x00\x00\x0f\x05\xc3" + b"\x00" * 21
    assert len(text) == 32
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    text_off = 64 + 56  # right after the single program header
    shstr_off = text_off + len(text)
    shoff = _align_up(shstr_off + len(shstrtab), 8)
    total = shoff + 3 * 64

    buf = bytearray(total)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8  # 64-bit, LE, SYSV
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        ident,
        2,  # e_type = EXEC
        0x3E,  # e_machine = x86-64
        1,  # e_version
        entry,
        64,  # e_phoff
        shoff,
        0,  # e_flags
        64,  # e_ehsize
        56,  # e_phentsize
        1,  # e_phnum
        64,  # e_shentsize
        3,  # e_shnum
        2,  # e_shstrndx (.shstrtab)
    )
    # Program header: one PT_LOAD covering headers + .text, R+X.
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        64,
        1,  # PT_LOAD
        5,  # flags R+X
        0,
        0x400000,
        0x400000,
        shstr_off,
        shstr_off,
        0x1000,
    )
    buf[text_off : text_off + len(text)] = text
    buf[shstr_off : shstr_off + len(shstrtab)] = shstrtab

    # Section headers: null, .text (PROGBITS, ALLOC|EXEC), .shstrtab (STRAIN).
    struct.pack_into("<IIQQQQIIQQ", buf, shoff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    struct.pack_into(
        "<IIQQQQIIQQ", buf, shoff + 64, 1, 1, 0x6, entry, text_off, len(text), 0, 0, 16, 0
    )
    struct.pack_into(
        "<IIQQQQIIQQ", buf, shoff + 128, 7, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0
    )
    return bytes(buf)
