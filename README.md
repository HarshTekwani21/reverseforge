# ReverseForge — Binary Analysis & Crackme Reversing Workbench

[![CI](https://github.com/HarshTekwani21/reverseforge/actions/workflows/ci.yml/badge.svg)](https://github.com/HarshTekwani21/reverseforge/actions/workflows/ci.yml) [![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A small, **stdlib-only** Python project that demonstrates the first steps of
binary reversing on files and formats it generates itself:

- **PE/ELF header parsing** — DOS/COFF/optional/section headers for PE32 and
  PE32+, and the ELF header, program headers and section headers for ELF32
  and ELF64. The demo also builds minimal PE and ELF fixtures byte-by-byte
  with `struct`, so it works with no external sample binaries. Any real
  file can be parsed with `analyze`.
- **Entropy + strings** — Shannon entropy (bits/byte) overall and per
  section, plus printable ASCII and UTF-16LE strings with file offsets.
- **A custom VM crackme** — a tiny stack bytecode VM (`RVVM` format) with
  `LOAD_CONST`, `LOAD_INPUT`, `XOR`, `ADD`, `CHECK_EQ`, `JUMP`,
  `JUMP_IF_FALSE`, `STORE`/`LOAD_SLOT` and halt opcodes. The generator
  encodes a random, seedable flag as a checking program; the solver
  **disassembles it and recovers the flag by static analysis** (abstract
  interpretation / constant propagation through the XOR key prologue),
  never by guessing candidates against the checker.
- **Python bytecode inspection** — a sample source string is compiled,
  wrapped in a 16-byte `.pyc`-style header + `marshal` payload, then taken
  apart again: constants, names and a `dis` disassembly are listed.

> Educational / defensive use only: analyse only binaries you own or have
> explicit permission to analyse.

## How to run

Requires Python 3.11+ (standard library only — nothing to install).

```powershell
python main.py demo                 # full pipeline, crackme seed 42
python main.py demo --seed 7        # same, with a different crackme seed
python main.py analyze main.py      # analyse any file (text in this case)
python main.py analyze samples\crackme.vm
python main.py analyze samples\minimal_pe.bin
python main.py analyze samples\sample.pyc
python -m pytest tests -q           # test suite (pytest if available)
python tests\test_smoke.py          # same tests, unittest only
```

`demo` writes its generated artifacts to `samples/` (`minimal_pe.bin`,
`minimal_elf.bin`, `crackme.vm`, `sample.pyc`) and finishes in well under
10 seconds. See `RESULTS.md` for actual measured output.

## Concepts

- **PE layout** (Windows): `MZ` DOS header → `e_lfanew` → `PE\0\0`
  signature → COFF header (machine, section count, timestamp) → optional
  header (entry point, image base) → 40-byte section headers (`.text`,
  `.rdata`, …).
- **ELF layout** (Linux/Unix): `\x7fELF` ident (class = 32/64-bit, data =
  endianness) → header (entry point, program/section header tables) →
  program headers (loadable segments, `PT_LOAD`) → section headers whose
  names are resolved through the `.shstrtab` string table. ELF headers
  carry **no timestamp** field, so that report line is PE-only.
- **Entropy**: close to 0 = repetitive (e.g. zero padding), close to
  8 bits/byte = indistinguishable from random (compressed/encrypted-like).
  A sudden high-entropy section inside an otherwise structured file is a
  classic triage signal.
- **Strings**: compilers leave paths, symbol names and messages in the
  binary. ASCII and wide (UTF-16LE) runs are both extracted, with offsets.
- **Static vs. dynamic reversing**: the VM solver never runs the checker
  with guessed input. It disassembles to a linear instruction list, then
  tracks each stack value abstractly — known constant, or "input byte *i*
  XOR *k*". The prologue computes the XOR key from two encoded constants
  (`(key ^ mask) ^ mask`); constant propagation through `STORE`/`LOAD_SLOT`
  unmasks it, and each `CHECK_EQ` against a constant then yields the flag
  byte by inverting the transform: `flag[i] = stored ^ key ^ i`. `run_vm`
  is used afterwards only to *verify* the recovered flag.
- **`.pyc` reversing**: a `.pyc` is magic (interpreter version) + flags +
  timestamp/size, then a marshalled code object. Constants (strings,
  numbers, nested code objects), names and bytecode instructions are all
  readable without executing it — which is why shipping `.pyc` files does
  not hide logic.

## VM format (`samples/crackme.vm`)

Header: `RVVM` magic, version byte, reserved byte, uint16 code length —
then code bytes. Jump operands are offsets into the code region.

| Opcode | Name | Operands | Meaning |
|---|---|---|---|
| `0x01` | `LOAD_CONST` | u8 | push constant |
| `0x02` | `LOAD_INPUT` | u8 index | push candidate[index] (0 if absent) |
| `0x03` | `XOR` | — | pop b, a; push a^b |
| `0x04` | `ADD` | — | pop b, a; push (a+b)&0xFF |
| `0x05` | `CHECK_EQ` | — | pop b, a; fail if a≠b |
| `0x06` | `JUMP` | u16 addr | unconditional jump |
| `0x07` | `JUMP_IF_FALSE` | u16 addr | pop; jump if zero |
| `0x08` | `STORE` | u8 slot | pop into slot (0–15) |
| `0x09` | `LOAD_SLOT` | u8 slot | push slot value |
| `0x0A`/`0x0B` | `HALT_SUCCESS`/`HALT_FAIL` | — | stop with result |

Each flag character is checked by the block `LOAD_INPUT i; LOAD_SLOT 0;
XOR; LOAD_CONST i; XOR; LOAD_CONST flag[i]^key^i; CHECK_EQ`, preceded by a
prologue that stores the decoded key in slot 0.

## File map

```
main.py                         CLI: `demo` pipeline and `analyze <file>`
reverse_forge/
  __init__.py                   package re-exports
  pe_elf.py                     PE/ELF parsers + struct-packed fixtures
  entropy_strings.py            Shannon entropy + ASCII/UTF-16LE strings
  vm_crackme.py                 RVVM bytecode: generator, VM, disassembler, static solver
  pyc_inspect.py                compile/marshal/disassemble .pyc-like blobs
tests/
  test_smoke.py                 unittest suite (PE/ELF fixtures, entropy, strings,
                                crackme solve for 3 seeds, pyc inspection)
samples/                        generated by `demo` (crackme.vm, fixtures, sample.pyc)
requirements.txt                "# stdlib only" — no third-party dependencies
README.md                       this file
RESULTS.md                      measured demo/test output
```

## Ethics note

Reverse engineering techniques are dual-use. This project is for learning
how file formats and bytecode work, and for analysing software you own or
are authorised to inspect (your own builds, CTF-style exercises you created,
open samples, defensive malware triage in a lab). Do not use it to bypass
licence checks, DRM, or protections on software you do not own, and do not
analyse or redistribute other people's binaries without permission.


## Project structure

```
01_reverse_engineering/
├── pyproject.toml          # packaging + `reverseforge` console entry point
├── main.py                 # thin shim -> reverse_forge.cli (back-compat)
├── reverse_forge/            # importable package (cli.py, __main__.py, modules)
├── scripts/run_demo.py     # run the demo
├── examples/             # small runnable examples
├── config/               # example configuration
├── docs/ARCHITECTURE.md
└── tests/
```

Install: `pip install -e .` then `reverseforge demo` (or `python -m reverse_forge demo`).
