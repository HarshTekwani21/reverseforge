# Architecture — reverseforge

reverse_forge/pe_elf.py (struct-packed PE32/PE32+/ELF32/ELF64 parsers + generated fixtures), reverse_forge/entropy_strings.py (Shannon entropy, ASCII/UTF-16LE strings), reverse_forge/vm_crackme.py (RVVM bytecode VM: generator, disassembler, static solver, executor), reverse_forge/pyc_inspect.py (.pyc marshal + dis), reverse_forge/cli.py (argparse CLI: demo/analyze).

Entry points: `reverseforge demo` (installed), `python -m reverse_forge demo`, `python main.py demo` (shim).
