# ReverseForge — Measured Results

Everything below is output from actually running the commands shown, on
Windows with Python 3.11.0. Excerpts are verbatim from those runs; the
only omission is the per-run memory address inside
`<code object ... at 0x...>` lines of the `dis` output, which changes on
every run. The full demo prints 271 lines including the complete VM
disassembly and complete `dis` listing.

`python main.py demo` completed with exit code 0 in 0.156 s (measured
with a stopwatch around the process).

## 1. PE / ELF fixtures generated and parsed in-memory

```text
--- generated PE32+ fixture (samples/minimal_pe.bin) ---
Format: PE32+
Magic:  4d5a
Machine: AMD64 (x86-64) (code 0x8664)
Class:  64-bit, little-endian
Entry point: 0x1000
Image base:  0x140000000
Timestamp: 1700000000 (2023-11-14T22:13:20+00:00)
Sections:
  .text        VA=0x1000 vsize=0xb file=[0x200 +0x40]
  .rdata       VA=0x2000 vsize=0x1f file=[0x240 +0x60]
Overall entropy: 1.1844 bits/byte
  .text        entropy=0.9186 bits/byte (64 bytes)
  .rdata       entropy=2.2003 bits/byte (96 bytes)

--- generated ELF64 fixture (samples/minimal_elf.bin) ---
Format: ELF64 EXEC
Magic:  7f454c46
Machine: EM_X86_64 (code 0x3e)
Class:  64-bit, little-endian
Entry point: 0x401000
Segments:
  PT_LOAD      vaddr=0x400000 file=[0x0 +0x98] memsz=0x98 flags=5
Sections:
  (null)       VA=0x0 vsize=0x0 file=[0x0 +0x0]
  .text        VA=0x401000 vsize=0x20 file=[0x78 +0x20]
  .shstrtab    VA=0x0 vsize=0x11 file=[0x98 +0x11]
Overall entropy: 1.4299 bits/byte
  (null)       (no raw data in file)
  .text        entropy=1.5613 bits/byte (32 bytes)
  .shstrtab    entropy=3.1019 bits/byte (17 bytes)
```

## 2. Entropy comparison + strings in the PE fixture

```text
Entropy of b'A'*1024:                 0.0000 bits/byte
Entropy of 1024 seeded random bytes:  7.8065 bits/byte
Entropy of this PE fixture:           1.1844 bits/byte

Strings in the PE fixture (4 found):
  0x000148 [ascii] .text
  0x00016f [ascii] `.rdata
  0x000240 [ascii] ReverseForgePE
  0x00024f [ascii] BuildId-PE32plus
```

(The leading backtick on `.rdata` is the last characteristics byte of the
preceding section header, `0x60`, which is itself printable — the strings
extractor is faithfully reporting raw runs.)

## 3. VM crackme (seed 42): disassembly excerpt, static solve, verification

```text
Wrote C:\Users\Tagbin\Documents\AI_Demos\GIT_Projects_New\projects\01_reverse_engineering\samples\crackme.vm (218 bytes) with --seed 42.
The XOR key/mask are encoded in the prologue; the expected
byte for each position is stored as flag[i] ^ key ^ i.

0000:  LOAD_CONST     24      ; 0118
0002:  LOAD_CONST     119     ; 0177
0004:  XOR                    ; 03
0005:  STORE          0       ; 0800
0007:  LOAD_INPUT     0       ; 0200
0009:  LOAD_SLOT      0       ; 0900
000b:  XOR                    ; 03
000c:  LOAD_CONST     0       ; 0100
000e:  XOR                    ; 03
000f:  LOAD_CONST     41      ; 0129
0011:  CHECK_EQ               ; 05
0012:  LOAD_INPUT     1       ; 0201
... (one such 7-instruction block per flag character, 18 in total) ...
00cd:  JUMP           0x00d1  ; 06d100
00d0:  HALT_FAIL              ; 0b
00d1:  HALT_SUCCESS           ; 0a

Flag recovered by static analysis: FLAG{30877432d102}
VM accepts the recovered flag: success=True (HALT_SUCCESS, 132 steps)
VM rejects a wrong candidate:    success=False (CHECK_EQ failed at 0x48: 0x5a != 0x59)
```

**Flag recovered for seed 42: `FLAG{30877432d102}`** — recovered by the
static solver (constant propagation), then verified by executing the VM
with it (accepted) and with `FLAG{000000000000}` (rejected).

Demo footer from the same run:

```text
Demo complete.
Recovered flag for seed 42: FLAG{30877432d102}
Artifacts written to samples/: minimal_pe.bin, minimal_elf.bin, crackme.vm, sample.pyc
```

## 4. Python bytecode (.pyc) inspection

```text
Compiled the sample source to a 460-byte .pyc-like blob (samples/sample.pyc), then inspected the blob:

Code object: <module> (file=<reverseforge-sample>, first line=1)
Args=0 kwonly=0 locals=0 stacksize=1 flags=16777216
Names: SECRET_MARKER, MAGIC_NUMBER_VALUE, check_marker
VarNames: 
Constants:
  'ReverseForgeSample727'
  12648430
  <code object check_marker, file '<reverseforge-sample>', line 5>
  None

All constants (including nested functions):
  'ReverseForgeSample727'
  12648430
  None
  'Return the magic number only for the exact marker string.'
  0
```

The demo then prints the full `dis` listing, e.g.
`LOAD_CONST 0 ('ReverseForgeSample727')`, `STORE_NAME 0 (SECRET_MARKER)`,
and for the nested function `LOAD_FAST 0 (value)`,
`LOAD_GLOBAL 0 (SECRET_MARKER)`, `COMPARE_OP 2 (==)`.

## 5. Parsing a real file (the running interpreter, `sys.executable`)

```text
Real file: C:\Users\Tagbin\AppData\Local\Programs\Python\Python311\python.exe
Format: PE32+
Magic:  4d5a
Machine: AMD64 (x86-64) (code 0x8664)
Class:  64-bit, little-endian
Entry point: 0x12a0
Image base:  0x140000000
Timestamp: 1666636167 (2022-10-24T18:29:27+00:00)
Sections:
  .text        VA=0x1000 vsize=0xd3c file=[0x400 +0xe00]
  .rdata       VA=0x2000 vsize=0xf56 file=[0x1200 +0x1000]
  .data        VA=0x3000 vsize=0x638 file=[0x2200 +0x200]
  .pdata       VA=0x4000 vsize=0x15c file=[0x2400 +0x200]
  .rsrc        VA=0x5000 vsize=0x13b90 file=[0x2600 +0x13c00]
  .reloc       VA=0x19000 vsize=0x30 file=[0x16200 +0x200]
```

## 6. `analyze` on a text file

```text
$ python main.py analyze main.py
File: main.py (9726 bytes)
Format: Unknown (magic=23212f75)
Overall entropy: 4.7888 bits/byte -- moderate
Strings (226 found, showing up to 80):
  0x000000 [ascii] #!/usr/bin/env python3
  ...
```

## 7. Tests

```text
$ python -m pytest tests -q
...........                                                              [100%]
11 passed in 0.04s

$ python tests\test_smoke.py
----------------------------------------------------------------------
Ran 11 tests in 0.006s

OK
```

Test coverage: PE fixture parse (machine/entry/timestamp/section names),
ELF fixture parse (machine/entry/`PT_LOAD`/section names), entropy of
random vs. repeated data, ASCII + UTF-16LE strings extraction, crackme
generate+solve recovering the exact flag for seeds 1, 42 and 2026 (plus VM
accept/reject and hand-written ADD/JUMP program), and `.pyc` disassembly
containing the expected constant `ReverseForgeSample727`.
