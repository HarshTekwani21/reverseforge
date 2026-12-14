"""ReverseForge -- binary analysis & crackme reversing workbench (stdlib only)."""

from . import entropy_strings, pe_elf, pyc_inspect, vm_crackme
from .entropy_strings import extract_strings, shannon_entropy, strings_with_offsets
from .pe_elf import (
    BinaryInfo,
    format_binary_info,
    make_elf_fixture,
    make_pe_fixture,
    parse_binary,
    parse_binary_file,
)
from .pyc_inspect import inspect_pyc_bytes, inspect_source, make_pyc_blob
from .vm_crackme import (
    format_disassembly,
    generate_crackme,
    run_vm,
    solve_vm,
    write_crackme,
)

__all__ = [
    "BinaryInfo",
    "entropy_strings",
    "extract_strings",
    "format_binary_info",
    "format_disassembly",
    "generate_crackme",
    "inspect_pyc_bytes",
    "inspect_source",
    "make_elf_fixture",
    "make_pe_fixture",
    "make_pyc_blob",
    "parse_binary",
    "parse_binary_file",
    "pe_elf",
    "pyc_inspect",
    "run_vm",
    "shannon_entropy",
    "solve_vm",
    "strings_with_offsets",
    "vm_crackme",
    "write_crackme",
]

__version__ = "1.0.0"
